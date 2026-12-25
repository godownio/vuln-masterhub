---
id: web-generic-xss-zzcms-ask-markit-bad-record-host-uri-stored
title: ZZCMS user/ask.php markit 把 Host/REQUEST_URI 写入后台非法操作记录：管理员查看时触发存储型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: zzcms-markit-host-uri-bad-record-stored-xss
tags:
- php
- xss
- stored-xss
- zzcms
- host-header
- request-uri
- audit
- admin
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:46:56+08:00'
  notes: 已对照原文与图27-32核对：user/ask.php do=modify 且 id<>0、editor 非本人时调 markit；markit 把 "http://".$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI'] 拼入 zzcms_bad(dose)，后台记录列表回显触发弹窗（图32）；stopsqlin 仅黑名单 REQUEST_URI 的 script 等关键字，Host 不受限；PoC 与图30/31一致。原文未明确受影响版本，未设 affected_versions。未验证点：未复现。
url: /docs/web/generic/xss/web-generic-xss-zzcms-ask-markit-bad-record-host-uri-stored/
draft: false
kb_aliases:
- markit XSS
- zzcms_bad 存储型 XSS
- Host 头 XSS
- REQUEST_URI 落库 XSS
- 非法操作记录 XSS
---

## 一句话结论

ZZCMS 的 `user/ask.php` 在 `do=modify` 且 `id` 指向他人问答记录时调用 `markit()`，后者把 `"http://".$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI']` 直接插入 `zzcms_bad` 表；管理员在后台查看"非法操作记录"时该 URL 未转义渲染，攻击者在 Host 头或请求 URI 里放 `<img src=1 onerror=alert(1)>` 即可在管理员会话执行脚本——一条把请求头/URI 落库、后台回显的存储型 XSS。

## 原理

- **触发链**：`user/ask.php` 顶部按 `$_GET['do']` 分发，`do=modify` 进入 `modify()`；`modify()` 取 `id` 后查 `zzcms_ask`，当 `$id<>0 && $rowzx["editor"]<>$username`（修改他人的问答）时调用 `markit()`，随后 `showmsg` 提示"非法操作！你的操作已被记录"。
- **落库点**：`markit()` 中：
  ```php
  $userip=$_SERVER["REMOTE_ADDR"];
  $url="http://".$_SERVER['HTTP_HOST'].$_SERVER['REQUEST_URI'];
  query("insert into zzcms_bad (username,ip,dose,sendtime)values('".$_COOKIE["UserName"]."','$userip','$url','".date('Y-m-d H:i:s')."')");
  ```
  `HTTP_HOST` 与 `REQUEST_URI` 都是攻击者完全可控的输入，拼接后原样入库，没有 HTML 编码。
- **触发点**：管理员后台的 IP/非法操作记录列表把 `zzcms_bad` 的 `dose`（URL）字段直接输出到页面，`<img src=1 onerror=alert(1)>` 被浏览器解析执行——原文截图中后台弹窗即来自此回显。
- **过滤边界**：`inc/stopsqlin.php` 只对 `REQUEST_URI` 做 `strpos` 黑名单（`script`、`%26%2399%26%`、`%2F%3Cobject`），`<img onerror>` 不含这些关键字可直接通过；`HTTP_HOST` 根本不在检查范围，Host 头里放任意标签都不会被拦。
- **为什么是存储型**：恶意 URL 持久化在 `zzcms_bad` 表，管理员每次打开记录列表都可能触发；且触发动作只需攻击者（任意登录用户）对他人 ask 记录发一次 modify 请求。

## 触发条件

- 目标为 ZZCMS（原文称"某 CMS 2019 版本"，代码与 `zzcms_*` 表前缀对应 ZZCMS）。
- 攻击者拥有一个可登录的前台账号（`user/ask.php` 在用户中心，需要会话）。
- 存在他人的 `zzcms_ask` 记录 id（`id<>0` 且 editor 非本人）。
- 管理员会查看后台非法操作记录列表；后台输出未做 HTML 转义。
- REQUEST_URI 变体需绕过 stopsqlin 关键字黑名单（用 `<img onerror>` 等不含 `script` 的载荷），Host 头变体无此限制。

## 利用步骤

1. 登录普通账号，任选一个不属于自己的 ask 记录 id（如 `id=8`）。
2. 发送 `GET /user/ask.php?do=modify&page=1&id=8`，并在 Host 头放入 `<img src=1 onerror=alert(document.domain)>`（或把同样载荷放进 URI 的 `s` 参数）。
3. 服务端执行 `markit()`，把含载荷的 URL 写入 `zzcms_bad`。
4. 管理员打开后台"非法操作记录/IP 列表"页面，载荷在管理员会话中执行。

## PoC

```http
GET /user/ask.php?do=modify&page=1&id=8 HTTP/1.1
Host: <img src=1 onerror=alert(document.domain)>
Cookie: UserName=<普通账号>; PHPSESSID=<会话>
```

```text
# 或 REQUEST_URI 变体（不含 script 关键字，可绕过 stopsqlin 黑名单）：
GET /user/ask.php?do=modify&page=1&id=8&s=<img src=1 onerror=alert(1)> HTTP/1.1
```

## 变体与关联

- 与 `web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass` 共用同一 stopsqlin REQUEST_URI 黑名单，但本卡是 **Host 头/URI 落库 → 后台回显**的存储型链，且 Host 头完全不在过滤范围。
- 通用模式：审计时顺着"记录非法操作/日志/审计"函数找 `$_SERVER` 拼接入库，再找后台回显点；日志类表通常缺少输出编码。
- 同类变体：把 `<svg onload>`、`<details open ontoggle>` 等不含 script 的标签放进 Host/URI；也可尝试 CRLF 注入 URL。

## 检测与防御

- 落库前对 `HTTP_HOST`/`REQUEST_URI` 做 URL 编码或 HTML 实体编码，后台回显时统一 `htmlspecialchars`。
- Host 头做域名格式校验（白名单正则），REQUEST_URI 黑名单升级为解码后白名单。
- 后台所有来自日志/记录表的字段按不可信数据处理；部署 CSP 限制 inline 事件处理器。
