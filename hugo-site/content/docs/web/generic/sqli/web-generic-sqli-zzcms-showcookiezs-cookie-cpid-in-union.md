---
id: web-generic-sqli-zzcms-showcookiezs-cookie-cpid-in-union
title: ZZCMS showcookiezs 把 cookie zzcmscpid 拼入 id in(...)：经模板标签 {#showcookiezs} 从 zs/search、zs_list 触发的 cookie 注入
type: scenario
domain: web
path: web/generic/sqli
technique: zzcms-showcookiezs-cookie-in-clause-sqli
tags:
- sqli
- php
- zzcms
- cookie
- in-clause
- template
- union
- audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:46:51+08:00'
  notes: 已对照原文与图20-26核对：zs\subzs.php showcookiezs 取 Cookie zzcmscpid，str_replace 空格\deleted 后拼 id in(...)；showlabel 的 {#showcookiezs;...} 标签经 fixed() case cookiezs 分发；zs\search.php 与 zs\zs_list.php 渲染模板触发；Cookie zzcmscpid=1) union select user(),version() 回显与截图一致。原文未明确受影响版本，未设 affected_versions。未验证点：未复现。
url: /docs/web/generic/sqli/web-generic-sqli-zzcms-showcookiezs-cookie-cpid-in-union/
draft: false
kb_aliases:
- zzcmscpid 注入
- showcookiezs 注入
- 模板标签 cookiezs
- zs_list.php 注入
- IN 子句 cookie 注入
---

## 一句话结论

ZZCMS 的 `zs/subzs.php` 中 `showcookiezs()` 读取 Cookie `zzcmscpid`，仅去掉空格和 `deleted` 字样就拼进 `select id,proname,img from zzcms_main where id in (<cookie>)`；该函数经 `showlabel()` 的 `{#showcookiezs:...}` 模板标签 → `fixed()` 分发调用，`zs/search.php` 与 `zs/zs_list.php` 读取并渲染含该标签的模板时触发，攻击者用 Cookie 闭合 `IN()` 列表后 UNION 回显 `user()`/`version()` 等数据。

## 原理

- **模板标签分发链**：模板（如 `template/red13/zs_search.htm`、`zs_list.htm`）中的 `{#showcookiezs:3,60,60}` 被 `showlabel($str)` 扫描；`showlabel` 遍历 `ad/zs/dl/.../cookiezs/...` 频道名，命中 `cookiezs` 后把 `:` 与 `}` 之间的参数交给 `fixed($cs,'cookiezs')`；`fixed()` 的 `switch` 中 `case 'cookiezs': return showcookiezs($cs);`。
- **注入点**：`showcookiezs($cs)` 读取 `$_COOKIE["zzcmscpid"]`，做 `str_replace(" ","")` 与 `str_replace("deleted","")` 后直接拼接：
  ```php
  $sql="select id,proname,img from zzcms_main where id in (".$cpid.") ...";
  ```
  Cookie 值处于 `IN(...)` 列表上下文，`1)` 可闭合列表，`union select ...` 追加结果集，`#` 注释尾部。
- **为什么可用 UNION**：查询结果被渲染到"您查看过的产品"列表（模板 `{#showcookiezs:3,60,60}` 位置），列数为 3（id、proname、img），UNION 的对应列会直接显示在页面上。
- **可达入口**：`zs/search.php` 与 `zs/zs_list.php` 都 `fopen("../template/".$siteskin."/zs_search.htm"|$skin)`、`fread` 后 `showlabel($strout)` 再 `echo`；访问这两个前台页面即触发，无需登录。
- **过滤边界**：`inc/stopsqlin.php` 只做 `addslashes(htmlspecialchars())` 且 `IN()` 上下文不需要引号；`deleted`/空格替换只影响关键字形式，不阻止括号闭合与 UNION。
- 原文用 Cookie `zzcmscpid=1) union select ...`（三列）在 `zs/zs_list.php`、`zs/zs_search.php` 页面回显了库信息（截图载荷以原文为准）。

## 触发条件

- 目标为 ZZCMS（原文称"某 CMS 2019 版本"，代码与 `zzcms_*` 表前缀对应 ZZCMS）。
- 模板中存在 `{#showcookiezs:...}` 标签（默认皮肤 `red13` 的 `zs_list.htm`、`zs_search.htm` 均含）。
- 能访问 `zs/search.php` 或 `zs/zs_list.php`，且可自定义 Cookie。
- 已知或可探测 `zzcms_main` 查询的三列结构（id、proname、img）。

## 利用步骤

1. 访问 `GET /zs/zs_list.php`，确认页面渲染"您查看过的产品"区块（说明 `showcookiezs` 被调用）。
2. 发送 `Cookie: zzcmscpid=1) union select 1,user(),version()#`，观察页面产品列表回显的库信息，确认三列 UNION 生效。
3. 替换 UNION 列做进一步取数（表名、管理员口令），或改用布尔/时间盲注。

## PoC

```http
GET /zs/zs_list.php HTTP/1.1
Host: target
Cookie: zzcmscpid=1) union select 1,user(),version()#
```

```text
# 页面"您查看过的产品"列表对应位置回显 user()/version()（三列：id、proname、img）
```

## 变体与关联

- 与同 CMS 的 `ajax/zs.php` cookie `pxzs` ORDER BY 注入卡互补：一个在 ORDER BY（无 UNION），一个在 `IN()` 列表（可 UNION 回显）。
- 通用模式：CMS 的"模板标签/短代码"解析链把用户 Cookie 传入任意查询函数，标签参数本身不可控时，Cookie 成为隐藏注入通道；审计时应顺着 `showlabel → fixed → show*` 分发枚举所有 `show*` 函数里的 SQL 拼接。
- 同族修复点：`show*` 函数内对 Cookie/参数统一 `intval`/白名单。

## 检测与防御

- `zzcmscpid` 等 id 列表参数按 `intval` 逐个转换后用参数化查询（`IN` 用占位符展开）。
- 模板标签分发函数对参数做类型校验；避免把 Cookie 直接传入 `show*` 渲染函数。
- 全局过滤对 `IN()`/括号上下文补充校验；WAF 关注 Cookie 中的括号闭合与 UNION。
