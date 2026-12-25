---
id: web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored
title: ZZCMS 后台 siteconfig 网站统计代码 sitecount 经 stripfxg 反转义后写入 config.php，首页输出存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: zzcms-stripfxg-reverse-escape-config-stored-xss
tags:
- php
- xss
- stored-xss
- zzcms
- filter-bypass
- source-audit
- config-write
cve: []
severity: medium
confidence: high
affected_versions: ZZCMS 2020（原文标注最后更新 2020-07-26）
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V887
  verified_at: '2026-11-17T03:27:15+08:00'
  notes: 已对照原文与图24-30核对：zc_check()（htmlspecialchars+addslashes）与 stripfxg()（stripslashes+htmlspecialchars_decode）源码与图24/25一致；图28 admin/siteconfig.php 写 define('sitecount',...) 前调用 stripfxg($_POST['sitecount'])；图29 后台填入 <script>alert(1)</script>；图30 首页弹窗。affects 原文明确 ZZCMS 2020，已设置。与 zt-show 卡同根因但入口/权限/sink 不同（后台配置→index.php vs 普通用户→zt/show.php），非同链。未验证点：需后台管理员会话，卡片已在触发条件与限制中注明。
url: /docs/web/generic/xss/web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored/
draft: false
kb_aliases:
- zzcms 后台存储型 XSS
- sitecount XSS
- stripfxg 反转义
- zc_check 被还原
- config.php 写入 XSS
---

## 一句话结论

ZZCMS 的 `zc_check()` 会用 `htmlspecialchars()+addslashes()` 过滤输入，但 `stripfxg()` 恰好做相反操作（`stripslashes()`，并在第二参为 true 时 `htmlspecialchars_decode()`）；后台 `admin/siteconfig.php` 在「网站统计代码」字段 `sitecount` 写进 `/inc/config.php` 之前调用 `stripfxg()` 把转义还原，于是 `<script>alert(1)</script>` 以原文落盘，首页 `/index.php` 输出该配置值时执行，形成面向所有访客的存储型 XSS。

## 原理

- 输入过滤：`inc/stopsqlin.php` 中 `zc_check()` 对 `$_COOKIE`、`$_POST`、`$_GET` 逐项执行 `htmlspecialchars(trim())` 与 `addslashes()`，正常情况下 `<` 会变成 `&lt;`，标签无法执行。
- 反转义函数：`inc/function.php` 的 `stripfxg($string,$htmlspecialchars_decode=false,$nl2br=false)` 先 `stripslashes($string)` 去掉 `addslashes()` 加的反斜杠，`$htmlspecialchars_decode=true` 时再 `htmlspecialchars_decode($string)` 把 HTML 实体还原为 `<`/`>`/引号——两个函数先后调用等于完全没有过滤。
- 写入点：`admin/siteconfig.php` 处理「网站统计代码」时，把 `$sitecount` 经 `stripfxg()` 处理后拼进 `"define('sitecount','".$sitecount."');"` 追加写入 `/inc/config.php`；因为实体被解码，`<script>` 原样进入配置文件。
- 输出点：首页 `/index.php` 读取并输出 `sitecount`（模板中直接 echo），存储的脚本在任何访客（含管理员）浏览首页时执行。攻击者先以管理员身份（或已劫持的后台会话）修改一次配置即可持久化。
- 根因是「先安全编码、后在更接近输出/落盘的位置主动解码」，与 YXcms 的 html_in/html_out 属同类模式；`stripfxg()` 注释写明用于「去反斜杠」，但对所有调用点无差别使用 `htmlspecialchars_decode` 破坏了 XSS 防护。

## 触发条件

- 目标为 ZZCMS 2020（原文审计版本）。
- 已取得后台会话（siteconfig 为后台功能，本漏洞不提供认证绕过）。
- `admin/siteconfig.php` 的站点配置写入逻辑使用 `stripfxg()` 且 `htmlspecialchars_decode` 生效（原文实测）。
- 首页模板输出 `sitecount` 配置值且未再做编码。

## 利用步骤

1. 登录后台，打开 `/admin/siteconfig.php`（网站设置）。
2. 在「网站统计代码」字段填入 `<script>alert(1)</script>` 并保存；服务端经 `zc_check` 转义后被 `stripfxg` 还原，写入 `/inc/config.php` 的 `define('sitecount', ...)`。
3. 访问前台首页 `/index.php`，脚本被执行（原文截图首页弹窗）。
4. 把 alert 换成外带/同源操作载荷，即可对全部访问首页的用户（包括管理员）执行脚本；配置文件被改写后持久生效，直到手工修改。

## PoC

```http
POST /admin/siteconfig.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <后台管理员会话>

<站点名称/地址等常规字段>&sitecount=<script>alert(1)</script>&...
```

```http
GET /index.php HTTP/1.1
Host: target
# 响应中包含 define('sitecount','<script>alert(1)</script>') 对应的输出，浏览器弹窗
```

## 变体与关联

- 变体：同文件其它写入 config.php 的配置项若同样经过 `stripfxg()`，均可作为持久化注入点；也可注入 PHP 代码形态，取决于配置写法（原文未验证 getshell）。
- 变体：`stripfxg()` 的 `htmlspecialchars_decode` 也可被用于还原 `&quot;`，在属性上下文/JS 字符串上下文构造更复杂的逃逸。
- 关联：[[web-generic-xss-zzcms-zt-show-user-content-stripfxg-stored]]——同 CMS 同根因（stripfxg 反转 zc_check）的前台展厅页存储型 XSS，入口与 sink 不同。
- 关联：[[web-generic-xss-yxcms-html-in-html-out-decode-stored-xss]]——输入实体化、输出再解码导致存储型 XSS 的同模式案例。
- 限制：需要后台权限；若配置值在输出前再次转义，本链失效。

## 检测与防御

- 防御：删除或封禁 `stripfxg()` 这类「输出前反转义」函数；输出编码只应在最终渲染点按上下文做一次。
- 防御：配置文件写入值做白名单/转义（如只允许统计代码中的已知安全片段），后台表单对 HTML 做富文本白名单过滤。
- 防御：config.php 等配置目录不可被 Web 直接访问；首页输出配置值时统一转义。
- 检测：`/inc/config.php` 内容出现 `<script`、`onerror`、`onload` 等；后台 siteconfig 保存请求的 `sitecount` 含 HTML 标签；首页响应出现异常内联脚本。
