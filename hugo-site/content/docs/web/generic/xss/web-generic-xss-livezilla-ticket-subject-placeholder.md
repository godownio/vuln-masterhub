---
id: web-generic-xss-livezilla-ticket-subject-placeholder
title: LiveZilla ticket.php 的 $subject 未经转义替换 <!--subject--> 模板占位符：工单主题 XSS
type: scenario
domain: web
path: web/generic/xss
technique: livezilla-ticket-subject-placeholder-xss
tags:
- php
- livezilla
- xss
- ticket
- subject
- template-placeholder
- product
cve: []
severity: medium
confidence: medium
status: verified
affected_versions: LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1287
  verified_at: '2026-12-15T05:25:15+08:00'
  notes: 已对照原文及 23 张图核对：ticket.php 106-112 行模板占位符 str_replace <!--subject-->,$subject 未转义（图19）、Ticket 页面弹窗 prompt '2'（Ticket 12810 Status Open，图20）、8.0.1.1 补丁 htmlentities($subject,ENT_QUOTES,"UTF-8")（图21）均与原文一致；原文未给主题 payload 原文，卡内已如实标注并给出推导 payload。affected_versions 初稿 before 8.0.1.1（8.0.1.0 及更低）与原文一致未改动；dedup rec=new，候选为其它产品；无 sources 字段，路径合法。未验证点：PoC 未复跑。
url: /docs/web/generic/xss/web-generic-xss-livezilla-ticket-subject-placeholder/
draft: false
kb_aliases:
- LiveZilla XSS
- FG-VD-19-087
- ticket.php XSS
- 工单主题 XSS
- subject 占位符注入
- LiveZilla ticket Subject XSS
---

## 一句话结论

LiveZilla Server 8.0.1.0 及更低的 `ticket.php` 第 109 行在生成工单页面时执行 `$html = str_replace("<!--subject-->",$subject,$html);`，把工单主题 `$subject` 不经任何转义直接替换进 HTML 模板占位符；工单主题可控的攻击者放入 HTML/JS 后，任何查看该工单页面的人（客服/管理员/自己）的浏览器都会执行；8.0.1.1 改为 `htmlentities($subject, ENT_QUOTES, "UTF-8")` 修复。

## 原理

- **代码（ticket.php 106-112 行）**：模板占位符逐个 `str_replace`：
  `$html = str_replace("<!--id-->",$_GET["id"],$html); $html = str_replace("<!--tid-->",Encoding::Base64UrlEncode($_GET["id"]),$html); $html = str_replace("<!--subject-->",$subject,$html); $html = str_replace("<!--tickets-->",$thtml,$html); $html = str_replace("<!--status-->",$status,$html); ...`
  其中 `$_GET["id"]` 另做了 Base64Url 编码用于 tid，而 `$subject`（工单主题）没有任何编码/转义。
- **为什么成立**：工单主题来自用户提交（LiveZilla 工单系统前台/邮件等途径），是 attacker-controlled 文本；被原样替换进 HTML 即等于存/反射型注入点。原文截图显示向工单主题注入 `<svg/onload=prompt(2)>` 类 payload 后，打开该工单页（Ticket: 12810, Status: Open）弹出 prompt "2"。
- **修复**：8.0.1.1 将第 109 行改为 `$html = str_replace("<!--subject-->",htmlentities($subject,ENT_QUOTES,"UTF-8"),$html);`（ENT_QUOTES 同时转义单双引号）。

## 触发条件

- LiveZilla Server before 8.0.1.1（8.0.1.0 及更低）。
- 攻击者能提交带 payload 的工单主题（工单创建入口）。
- 有人查看该工单页面（客服/管理员在后台打开工单即触发）。

## 利用步骤

1. 在工单创建入口提交主题，放入 HTML/JS payload（原文演示效果为 `prompt(2)`，截图见 Ticket 页面弹窗）。
2. 客服/管理员打开该工单页面（ticket.php?id=<工单 id>），`<!--subject-->` 被 payload 替换，JS 在其浏览器执行。
3. 将 prompt 换成窃取会话/发起后台请求的 JavaScript。
4. 修复验证：8.0.1.1 用 htmlentities 后 payload 只显示为文本。

## PoC

原文未给出主题 payload 的文本，只给出执行截图（Ticket 页面弹出内容为 2 的 prompt）；页面上下文下的 payload 形如：

```html
"><svg/onload=prompt(2)>
```

## 变体与关联

- 同产品其他 XSS：[[web-generic-xss-livezilla-chat-create-ticket-stored]]（访客聊天消息 → 管理员 Create Ticket 弹窗）、[[web-generic-xss-livezilla-mobile-accept-language-header]]（Accept-Language 头反射）。
- 同类“模板占位符 str_replace 未转义”XSS：占位符替换模式在 LiveZilla 多个页面模板中普遍使用（id/tid/subject/status/tickets 等），其余占位符也需检查是否可被用户输入影响。
- 边界：需要有工单主题的写入途径及查看该工单的用户。

## 检测与防御

- 修复：所有输出到 HTML 的变量用 `htmlentities($x, ENT_QUOTES, "UTF-8")` 或模板引擎自动转义；升级 LiveZilla 至 8.0.1.1+。
- 检测：工单主题含 `<`、`svg`、`onload`、`script` 等；查看工单时浏览器出现异常弹窗/外联。
- 防御：响应头 CSP；对主题做输入过滤只能是补充，关键是输出编码。
