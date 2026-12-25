---
id: web-generic-sqli-zzcms-top-http-host-userdomain-union
title: ZZCMS zt/top.php 把 Host 头拼入 userdomain 查询：任意包含 top.php 的页面可经 Host 头做 UNION/时间盲注
type: scenario
domain: web
path: web/generic/sqli
technique: zzcms-top-http-host-userdomain-sqli
tags:
- sqli
- php
- zzcms
- host-header
- union
- time-blind
- audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:46:42+08:00'
  notes: 已对照原文与图05-07核对：zt/top.php 第5行 select * from zzcms_userdomain where domain='".$_SERVER['HTTP_HOST']."' and passed=1 and del=0；zc_check 只覆盖 GET/POST/COOKIE；companyshow/contact/job 均 include top.php；Host 头 tmi' union select sleep(3),2,3,4,5# 与截图一致。原文未明确受影响版本，未设 affected_versions。未验证点：未复现。
url: /docs/web/generic/sqli/web-generic-sqli-zzcms-top-http-host-userdomain-union/
draft: false
kb_aliases:
- Host 头 SQL 注入
- $_SERVER['HTTP_HOST'] 注入
- zzcms userdomain 注入
- companyshow.php 注入
- 请求头绕过 zc_check
---

## 一句话结论

ZZCMS 的 `zt/top.php` 用 `$_SERVER['HTTP_HOST']` 拼接查询 `select * from zzcms_userdomain where domain='<Host>' and passed=1 and del=0`；CMS 的全局过滤 `inc/stopsqlin.php` 只对 `$_GET/$_POST/$_COOKIE` 做 `zc_check`，完全不覆盖 `$_SERVER`，于是任何 include 了 `top.php` 的页面（如 `/zt/companyshow.php`）都可以用 Host 头闭合引号做 SQL 注入，原文用 `Host: tml' union select sleep(3),2,3,4,5#` 时间盲注验证。

## 原理

- **过滤盲区**：`inc/stopsqlin.php` 中 `if($_REQUEST){ $POST=zc_check($_POST); $GET=zc_check($_GET); $COOKIE=zc_check($_COOKIE); @extract(...) }`，`zc_check` 对单/双引号、反斜杠做 `addslashes(htmlspecialchars())`；但 `$_SERVER['HTTP_HOST']` 不在处理范围内，Host 头里的单引号原样进入 SQL。
- **拼接点**：`zt/top.php` 第 4-6 行：
  ```php
  $editor=substr($_SERVER['HTTP_HOST'],0,strpos($_SERVER['HTTP_HOST'],'.')); // 从二级域名中获取用户名
  $rs=query("select * from zzcms_userdomain where domain='".$_SERVER['HTTP_HOST']."' and passed=1 and del=0");
  ```
  Host 值处于单引号字符串上下文，`'` 即可闭合；Host 头本身允许包含引号、空格、注释符等字符。
- **可达性**：`zt/companyshow.php`、`zt/contact.php`、`zt/job.php` 等页面都 `include("top.php")`，访问这些前台页面即触发该查询，无需登录。
- **注入形态**：`Host: tml' union select sleep(3),2,3,4,5#` 使查询变为 `... where domain='tml' union select sleep(3),2,3,4,5#' and passed=1 and del=0`，列数按 `zzcms_userdomain` 字段数补齐；也可用报错/布尔/UNION 回显（页面会输出 userdomain 相关字段时）。
- **为什么是"绕过过滤"而非新缺陷**：根因仍是字符串拼接 SQL；Host 头只是输入通道——与 User-Agent/XFF 注入同族，但 Host 头常被遗漏得更彻底，且部分 WAF 不检查 Host。

## 触发条件

- 目标为 ZZCMS（原文称"某 CMS 2019 版本"，代码与 `zzcms_*` 表前缀对应 ZZCMS）。
- Web 服务器接受自定义 Host 头（直连 IP/域名访问即可；部分 CDN/反代可能规范化 Host）。
- 存在 include `zt/top.php` 的前台入口（原文 `/zt/companyshow.php`）。
- 已知或可探测 `zzcms_userdomain` 的列数（UNION 场景）。

## 利用步骤

1. 访问 `GET /zt/companyshow.php`，确认页面正常（说明 top.php 被包含）。
2. 发送 `Host: tml' union select sleep(3),2,3,4,5#`，观察响应延迟约 3 秒确认注入。
3. 按列数把 `sleep(3)` 换成 `user()`、`database()`、子查询或布尔条件，做 UNION/盲注取数。
4. 若页面回显 userdomain 字段，可直接 UNION 回显管理员相关数据。

## PoC

```http
GET /zt/companyshow.php HTTP/1.1
Host: tml' union select sleep(3),2,3,4,5#
Connection: close
```

```text
（响应延迟约 3 秒，确认 Host 头进入 SQL 且可 UNION 求值；列数按 zzcms_userdomain 实际字段调整）
```

## 变体与关联

- 与 `web-generic-sqli-http-header-injection` 卡同族（UA/XFF/Cookie/Referer 注入），本卡补充 **Host 头**这一最易被过滤遗漏的通道与具体 zzcms 拼接点。
- Host 头的其他利用面：密码重置链接投毒、缓存投毒、开放重定向；同一 Host 值也可能被写入日志表形成二次注入。
- 审计要点：全局过滤函数只覆盖 GET/POST/COOKIE 时，逐个检查 `$_SERVER['HTTP_HOST']/HTTP_REFERER/HTTP_USER_AGENT` 的 SQL 拼接。

## 检测与防御

- 数据库查询不拼接 Host；需要域名匹配时用参数化查询或白名单校验（`preg_match` 域名正则）。
- 全局过滤器把 `$_SERVER` 相关字段也纳入转义，或在入口处校验 Host 格式并拒绝含引号/空白/注释符的值。
- WAF 增加 Host 头检查；数据库账户最小权限降低 UNION 危害。
