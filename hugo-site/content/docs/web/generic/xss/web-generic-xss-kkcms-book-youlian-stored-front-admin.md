---
id: web-generic-xss-kkcms-book-youlian-stored-front-admin
title: KKCMS 留言板与友链存储型 XSS：仅 addslashes + 要求含汉字的弱校验，前台模板与后台管理页均原样输出
type: scenario
domain: web
path: web/generic/xss
technique: kkcms-book-youlian-stored-xss-front-admin
tags:
- php
- kkcms
- xss
- stored
- addslashes
- front-admin
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1187
  verified_at: '2026-12-13T20:32:28+08:00'
  notes: 已对照原文全文与46张图核验：book.php 汉字正则+addslashes 入库（图36/37/38）、前台模板原样 echo（图39）、后台 cms_book.php 原样 echo（图40/41/42）、youlian.php 同构（图43/44）、后台友链管理弹窗（图45）与数据库记录（图41）均与原文一致；留言需过验证码、作者测试时改比较符的细节已如实注明；原文未标注版本，affected_versions 留空正确。未验证点：未复跑。
url: /docs/web/generic/xss/web-generic-xss-kkcms-book-youlian-stored-front-admin/
draft: false
kb_aliases:
- KKCMS 存储型 XSS
- book.php 留言板 XSS
- youlian.php 友链 XSS
- 前后台双杀存储型 XSS
- 汉字正则绕过 XSS
---

## 一句话结论

KKCMS 的求片留言板 `book.php` 与友情链接申请 `youlian.php` 只用 `preg_match` 要求昵称/内容包含汉字（`[\x7f-\xff]+`）并做 `addslashes` 后就把输入插入数据库，前台模板（`template/<皮肤>/book.php`、`youlian.php`）与后台管理页（`cms_book.php`、`cms_youlian.php`）从数据库取出后都直接 `echo`，没有任何 HTML 编码；提交 `我<img src=1 onerror=alert(/xss/)>` 这样的带汉字 payload 即可在留言板前台展示页与后台留言管理页同时触发存储型 XSS，友链申请同理在后台友链管理页触发。

## 原理

- **book.php 的校验逻辑**：接收 `userid`/`content` 后用 `preg_match("/[\x7f-\xff]+(?:\s*[\x7f-\xff]+)*/", ...)` 判断“必须包含汉字”，不满足就 `<script>alert('内容填写不合法')</script>` 并 `die`；满足后 `$data['content']=addslashes($_POST['content'])`、`$data['userid']=$_POST['userid']`，经 `arsort` 后拼 `insert into xtcms_book (...) values (...)` 入库（原文截图显示插入语句由数组键值拼接）。
- **为什么要带汉字**：正则只要求出现汉字字符，标签、事件属性、引号等 HTML/JS 字符不在禁止范围内；`我<img src=1 onerror=alert(/xss/)>` 同时满足“含汉字”和“可执行 JS”，过滤形同虚设。
- **addslashes 不防 XSS**：`addslashes` 只给引号加反斜杠，防止 SQL 字符串闭合；HTML 输出阶段反斜杠无意义，浏览器仍按 `<img onerror>` 解析执行。数据入库后反斜杠也不会阻止标签生效。
- **前台输出点**：`template/<皮肤>/book.php` 中 `echo $row['userid']`、`echo $row['content']` 直接输出留言（同一模板还输出 `id`、`Reply` 等），无 `htmlspecialchars`。
- **后台输出点**：后台留言管理 `cms_book.php` 同样 `echo $row['id']`、`$row['userid']`、`$row['content']`、`$row['Reply']`，管理员打开留言列表即触发——形成“前台提交、后台中招”的存储型 XSS，可用于窃取管理员会话或借管理员浏览器发起操作。
- **友链同构**：`youlian.php` 把 `$_POST['content']`（网站名/地址/简介文本）`addslashes` 后 `insert into xtcms_youlian`，后台 `cms_youlian.php`（友链管理/审核）原样输出列表数据，提交带标签的友链内容即可在后台触发存储型 XSS；前台 `template/<皮肤>/youlian.php` 若展示通过审核的友链同样受影响。
- **原文验证**：留言 payload 先因验证码字段较多被作者临时把比较符从 `!=` 改为 `==`（说明默认流程需要验证码，真实目标需先通过验证码或复用验证码），入库后前台留言列表与后台留言列表均弹窗 `/xss/`；数据库截图中可见 `鎂?img src=1 onerror=alert(/xss/)>` 等带汉字前缀的记录。

## 触发条件

- 目标为 KKCMS/xtcms（文中未标注具体版本）。
- 留言板（book.php）与友链申请（youlian.php）可未授权提交；留言通常需要图形验证码（可正常识别或利用同 CMS 的验证码复用问题）。
- 输入只需包含至少一个汉字即可通过正则；后台管理员会查看留言/友链管理页（或前台访客查看留言）。
- 输出页面未做 HTML 编码、未启用阻止内联脚本的 CSP。

## 利用步骤

1. 打开留言板 `book.php`，确认需要填写昵称、内容与验证码；构造含汉字前缀的 payload，例如昵称/内容为 `我<img src=1 onerror=alert(/xss/)>`。
2. 通过验证码校验后提交，服务端把内容 `addslashes` 后写入 `xtcms_book`，页面提示留言成功并包含前台留言列表模板。
3. 前台留言列表读取数据库并原样 echo，访问 `book.php` 即执行脚本（原文前台弹窗）。
4. 管理员进入后台留言管理（`cms_book.php`）时同样触发 XSS（原文后台弹窗），可把 payload 换成窃取管理员 Cookie/token、自动添加管理员账号或审核恶意友链的 JS。
5. 友链：在 `youlian.php` 提交含标签的网站名称/地址/简介（含汉字过校验），管理员在后台 `cms_youlian.php` 审核列表处触发；作用同留言板。

## PoC

```http
POST /cms/kkcms/book.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

submit=1&userid=%E6%88%91<img src=1 onerror=alert(/xss/)>&content=%E6%88%91<img src=1 onerror=alert(/xss/)>&verifycode=<CODE>
```

```http
POST /cms/kkcms/youlian.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

submit=1&content=%E6%88%91<img src=1 onerror=alert(/xss/)>
```

原文在本地环境将验证码比较改为恒等以便测试；入库记录形如 `鎂?img src=1 onerror=alert(/xss/)>`，前台与后台留言/友链列表均弹窗 `/xss/`。

## 变体与关联

- 变体：payload 可用 `<svg onload=alert(1)>`、`<details open ontoggle=...>` 等；汉字前缀也可换成任意中文（如“求片”“友链”）。
- 变体：若验证码无法通过，可结合 [[web-generic-auth-captcha-client-refresh-session-reuse]] 类验证码复用问题，或利用后台默认弱口令登录后从后台提交。
- 关联：[[web-generic-xss-kkcms-getpagehtml-pagination-href-reflected]]（同 CMS 的反射型 XSS，同属输出未编码）；与库内其它“输入过滤宽松 + 输出无编码”的存储型 XSS 卡为同类。
- 边界：若目标对留言/友链内容做 HTML 实体编码、白名单标签过滤，或后台列表使用编码输出，则失效；留言必须通过验证码；`addslashes` 不构成任何 XSS 防护。

## 检测与防御

- 检测：留言/友链内容中出现 `<img`、`onerror`、`<script`、`<svg` 等标签/事件；数据库 `xtcms_book.content`/`xtcms_youlian` 字段存在 HTML 片段；前台/后台留言列表页面渲染时出现异常脚本请求；管理员会话在查看留言后发生异常操作。
- 防御：输出时对用户数据统一 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')`（前台与后台模板都要改）；入库前使用 HTML 白名单过滤（如 `strip_tags` 白名单或 HTMLPurifier），不要只校验“是否含汉字”；`addslashes` 只用于 SQL 上下文且应改为参数化查询；部署 CSP 限制内联脚本；会话 Cookie 设置 HttpOnly 与 SameSite。
