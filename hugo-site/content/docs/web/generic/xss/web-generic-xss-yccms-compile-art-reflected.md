---
id: web-generic-xss-yccms-compile-art-reflected
title: YCCMS 3.4 /compile/1.php 直接 echo $_GET[art]：未过滤反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: yccms-compile-art-reflected-xss
tags:
- php
- yccms
- cms
- xss
- reflected
cve: []
severity: medium
confidence: high
affected_versions: YCCMS v3.4
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V894
  verified_at: '2026-11-17T07:16:13+08:00'
  notes: 已对照原文与截图核对：Seay 审计报告 /compile/1.php echo $_GET['art']（img04），1.php 源码 line22-23 为 <?php if($_GET['art']):?><dd>...<?php echo $_GET['art'];?>（img06），img07 访问 /yccms///compile/1.php?art=<script>alert(1)</script> 弹出 alert(1)（对话框来源 127.0.0.1）。已修正卡内『弹出 127.0.0.1:1 的 alert』表述（staging 与 knowledge 同步）。affected_versions 按原文 v3.4 源码包设置。判重：与其他 CMS 参数回显 XSS 产品/端点不同，dedup 全 related，dup-scan 无本卡 pair。未复现。
url: /docs/web/generic/xss/web-generic-xss-yccms-compile-art-reflected/
draft: false
kb_aliases:
- YCCMS XSS
- compile/1.php art 参数
- echo $_GET['art']
- YCCMS 反射型 XSS
---

## 一句话结论

YCCMS 3.4 的 `/compile/1.php` 在页面中直接 `echo $_GET['art']` 且无任何 HTML 编码，访问 `/compile/1.php?art=<script>alert(1)</script>` 即可在受害者浏览器执行任意 JS（反射型 XSS），可用于钓鱼/窃取会话或配合后台功能发起操作。

## 原理

- **直接输出**：编译生成的页面模板中包含 `<?php if ($_GET['art']) : ?><dd><span class="state">内容生成完毕！共 <?php echo $_GET['art']; ?> 条</span></dd><?php endif; ?>`，`art` 参数未经 `htmlspecialchars` 等编码就进入 HTML 响应。
- **为什么可执行**：浏览器把响应中的 `<script>` 当作脚本解析；服务端没有 CSP、XSS 过滤器或输入白名单，标签原样输出即触发。
- **利用面**：`/compile/1.php` 属于静态生成模块的编译页面，路径可直接访问（原文未登录即可复现），攻击者把恶意链接发给管理员/用户，脚本在其会话上下文执行，可读取页面数据、伪造请求或跳转钓鱼页。
- **为何不是存储型**：payload 只存在于 URL 参数中，不落库，随每次请求回显。

## 触发条件

- 目标为 YCCMS v3.4（原文标注）。
- `/compile/1.php` 可从攻击者网络访问（无需登录，原文直接访问验证）。
- 受害者点击构造好的链接（浏览器无 XSS Auditor/CSP 拦截）。

## 利用步骤

1. 确认目标部署 YCCMS，访问 `/compile/1.php` 正常返回。
2. 构造 `http://target/compile/1.php?art=<script>alert(document.domain)</script>`。
3. 将链接发送给管理员/用户；脚本在其浏览器执行。
4. 替换为窃取 Cookie、发起后台请求（如添加管理员、写文件）或钓鱼的 JS，按目标后台功能设计利用。

## PoC

```http
GET /compile/1.php?art=<script>alert(1)</script> HTTP/1.1
Host: target
```

原文实测页面弹出 `alert(1)`（对话框来源显示 127.0.0.1），证明脚本执行。

## 变体与关联

- 同一 CMS 其他 `echo $_GET[...]` 的编译/静态生成页面（`/compile/*.php`）可用同样方式测试。
- 若 `<script>` 被 WAF 拦截，可尝试 `onerror`、`<svg/onload>`、大小写/编码变体。
- 关联：库内其他反射型 XSS 卡（参数直出模板）。

## 检测与防御

- 检测：请求参数含 `<script`/`onerror`/`javascript:` 等特征；响应中出现未编码的参数值。
- 防御：输出统一 `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')`；模板开启自动转义；对编译/测试页面加访问控制或下线；部署 CSP。
