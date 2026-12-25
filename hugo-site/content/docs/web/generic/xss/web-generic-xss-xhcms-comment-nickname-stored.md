---
id: web-generic-xss-xhcms-comment-nickname-stored
title: 熊海CMS 留言昵称存储型 XSS：只对 content 做 strip_tags，name 未过滤入库并在文章/留言页原样输出
type: scenario
domain: web
path: web/generic/xss
technique: xhcms-comment-nickname-stored-xss
tags:
- php
- xss
- stored-xss
- strip-tags
- cms
- source-audit
- xhcms
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V874
  verified_at: '2026-11-16T21:05:05+08:00'
  notes: 已对照原文与全部 34 张图片核对：submit.php 第48行仅 $content=addslashes(strip_tags($content))，name/mail/url 未过滤入库 interaction 表；图25-28 复现评论昵称与留言昵称存储型 XSS（content&cid=9 弹 1、contact 弹 5），content.php 126-141 行及留言展示未做 htmlspecialchars；PoC 表单地址与参数与原文一致。dedup 最高候选 contact page 反射型+manageinfo 后台存储型为不同 sink/触发面，force 理由成立；dup-scan 无本卡 pair。原文未给受影响版本区间（xhcms v1.0 为审计对象版本，沿用同 CMS 既有卡做法未设 affected_versions）；未复跑 PoC
url: /docs/web/generic/xss/web-generic-xss-xhcms-comment-nickname-stored/
draft: false
kb_aliases:
- xhcms 存储型 XSS
- 熊海CMS 留言 XSS
- 昵称存储 XSS
- strip_tags 漏掉昵称
- 前台评论昵称 XSS
---

## 一句话结论

熊海CMS 的留言/评论提交接口 `files/submit.php` 只对评论正文 `content` 调用了 `strip_tags`，昵称 `name` 等字段未做任何 HTML 过滤就拼进 `interaction` 表；前台文章页 `files/content.php` 与留言板 `files/contact.php` 输出昵称时也没有 `htmlspecialchars`，未登录访客提交 `name=<script>alert(1)</script>` 即可形成存储型 XSS，所有访问该文章/留言页的访客都会触发。

## 原理

- **过滤不对称**：源码中只有 `$content=addslashes(strip_tags($content));` 一处对正文做了标签剥离，`$name=$_POST['name']`、`$mail`、`$url` 等直接取自请求；开发者以为「正文过滤了」就安全了，昵称成为漏网字段。
- **入库与输出都不编码**：`name` 被拼进 `INSERT INTO interaction (...) VALUES (...)` 持久化；`content.php` 从 `$pinglun` 数组取出 `name` 后直接 `echo` 到 HTML（留言板同理）。`strip_tags` 没有作用于昵称，输出端也没有 `htmlspecialchars`，两层都缺失。
- **利用入口无需登录**：提交接口只 `session_start()` 后直接处理 POST，不要求登录；攻击者在任意文章下留言即可把 payload 写进库，之后任何用户浏览该文章都会执行。
- **与反射型 XSS 的区别**：payload 持久化在数据库，不依赖受害者点击构造好的链接；影响所有访问者，且可配合后台 GET 删除接口做蠕虫式操作。
- **为什么 `addslashes` 不在输出路径上**：即使某些字段经过 `addslashes`，它面向 SQL 字符串转义，`<`、`>`、空格等 HTML 关键字符不受影响，也不是输出编码。

## 触发条件

- 目标为熊海CMS/xhcms，前台留言/评论功能开启（`?r=submit` 可 POST）。
- 攻击者能访问评论表单对应的文章或留言页（`?r=content&cid=<id>`、`?r=contact`）。
- 页面输出昵称时未做 HTML 编码，且无 CSP 等缓解措施。

## 利用步骤

1. 打开任意文章页，记录评论表单提交地址（形如 `/?r=submit&type=comment&cid=1`）。
2. 提交评论：`name` 填 `<script>alert(1)</script>`，`content` 填正常文本，`mail`/`url` 随意（正文会被 `strip_tags`，昵称不会）。
3. 重新访问该文章页 `/?r=content&cid=1`，页面渲染昵称时弹窗；留言板页面 `?r=contact` 同样触发。
4. 实战化：把 `alert` 换成窃取 Cookie 或发起后台操作的 JS；文章页每次被访问都会执行，形成持久化攻击面。

## PoC

```http
POST /?r=submit&type=comment&cid=1 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

name=%3Cscript%3Ealert(1)%3C%2Fscript%3E&mail=a%40b.c&url=&content=test&cid=1
```

随后访问：

```http
GET /?r=content&cid=1 HTTP/1.1
Host: target
```

（原文环境部署在子目录时因跳转路径写死根目录导致回跳失败，把站点根目录改为 xhcms 后复现成功；payload 与漏洞点不变。）

## 变体与关联

- 同 CMS 的 contact `page` 反射型 XSS 与 manageinfo 后台存储型 XSS 见 [[web-generic-xss-xhcms-contact-reflected-manageinfo-stored]]；本卡是前台评论昵称这一独立输出点，影响面为所有访客。
- 同 CMS 的 adset textarea 存储 XSS 见 [[web-generic-xss-xhcms-adset-ad1-textarea-breakout]]。
- Cookie 判空鉴权绕过见 [[web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass]]，可配合存储型 XSS 操作后台。
- 通用模式：只对部分字段做 `strip_tags`/转义、漏掉其他回显字段；审计时逐个字段核对「入库过滤 + 输出编码」。

## 检测与防御

- 输出编码：昵称、邮箱、网址等所有回显到 HTML 的字段使用 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')` 或模板自动转义。
- 输入侧：对昵称做长度与字符白名单校验，不能只用 `strip_tags` 或 `addslashes` 代替输出编码。
- 存储型检测：关注评论昵称字段中的 `<script`、`onerror=`、`<svg` 等标签；对已入库内容做批量扫描与清理。
- 会话防护：后台 Cookie 加 `HttpOnly`，降低存储型 XSS 窃取会话的收益。
