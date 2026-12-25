---
id: web-php-zzcms-adv-oldimg-unlink-path-traversal-delete-global-filter-stopsqlin
title: ZZCMS 8.2 user/adv.php?action=modify 的 oldimg 未过滤直接 ../ 拼接 unlink：路径穿越删任意文件；另类用法不打 install.lock 重装，而是删 inc/stopsqlin.php 全局过滤脚本，让后续 POST 的尖括号不再被 htmlspecialchars 实体化
type: scenario
domain: web
path: web/php
technique: zzcms-adv-oldimg-unlink-delete-global-filter-script
tags:
- php
- cms
- zzcms
- arbitrary-file-delete
- unlink
- path-traversal
- filter-bypass
- waf-bypass
- stopsqlin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: '8.2'
verification:
  verified_by: verifier-V1461
  verified_at: '2026-12-21T07:17:03+08:00'
  notes: 已对照原文与截图核对；user/adv.php action=modify 的 oldimg<>img 时 $f="../".$oldimg unlink 路径穿越、普通用户可触发、删 inc/stopsqlin.php 解全局过滤及删后登录失效的时序说明均与原文一致。
url: /docs/web/php/web-php-zzcms-adv-oldimg-unlink-path-traversal-delete-global-filter-stopsqlin/
draft: false
kb_aliases:
- zzcms 任意文件删除 adv.php
- oldimg unlink 路径穿越
- 删 stopsqlin.php 解全局过滤
- 删除全局过滤脚本
- zzcms 8.2 另类 getshell
- 任意文件删除删安全过滤脚本
---

# 一句话结论

ZZCMS 8.2 的 `/user/adv.php?action=modify` 在 `$oldimg<>$img` 时执行 `$f="../$oldimg"; unlink($f)`，`oldimg` 未做任何过滤——普通用户即可用 `oldimg=inc/stopsqlin.php` 路径穿越删掉全局过滤脚本 `inc/stopsqlin.php`；该脚本一删，GET/POST/COOKIE 的全局 `htmlspecialchars` 实体化就整体失效，后续请求可原样提交 `<?php ...?>` 等尖括号内容（原文把它作为「另类 getshell」的前置：不删 install.lock 重装，而是删全局过滤，配合后台配置写入 CSRF 写一句话）。

# 原理

- **删除点（source→sink）**：`/user/adv.php` 的 `action=modify` 分支先 `update zzcms_textadv ... where username='".$_COOKIE["UserName"]."'`，然后判断 `if ($oldimg<>$img)`，成立就 `$f="../$oldimg"; if (file_exists($f)) unlink($f);`。`$oldimg` 来自 POST，没有任何过滤/白名单，`../` 前缀让 `oldimg=inc/stopsqlin.php` 实际指向 `/inc/stopsqlin.php`（相对 `/user/` 上一级），可删应用进程有权限的任意文件（路径穿越任意文件删除）。
- **权限**：该功能在用户中心，普通注册用户即可调用（原文请求带普通用户 Cookie，`UserName=123456789`）。
- **为什么删全局过滤是「另类用法」**：ZZCMS 的全局过滤（`inc/stopsqlin.php`，各入口 include）会对 GET/POST/COOKIE 做 `htmlspecialchars`/addslashes 实体化，`<`、`>` 提交后进库/写文件都变成实体，配置文件写不进可执行 PHP。删掉该脚本文件后，后续请求不再经过全局过滤，尖括号原样进入——这为「后台写配置写马」「存储型 XSS payload 的尖括号」等后续步骤解封。常规利用是删 `install/install.lock` 触发重装（见关联卡），本卡是删过滤脚本。
- **副作用与前序**：`inc/stopsqlin.php` 被删后**用户将无法正常登录**（全局过滤缺失导致登录流程出问题），所以删除必须发生在管理员已经登录之后；原文用 XSS 让管理员浏览器在自己会话里顺序发请求（先删过滤 → 隔 3 秒再写配置），并提醒 JS 里要检查 cookie 是管理员才删，否则非管理员查看资料也会触发删除、把管理员锁在外面。
- **请求示例**：`POST /user/adv.php?action=modify`，body `adv=...&advlink=...&company=...&oldimg=inc/stopsqlin.php&img=1.txt&Submit22=修改`（`oldimg` 与 `img` 不同即触发 unlink）。

# 触发条件

- 目标为 ZZCMS 8.2（原文版本）。
- 攻击者拥有普通用户账号并能访问 `/user/adv.php?action=modify`。
- `$oldimg` 未过滤、`$f="../$oldimg"` 直接 `unlink`，且待删文件对 Web 进程可写/可删。
- 删除全局过滤脚本时管理员已处于登录态（脚本删除后用户无法正常登录）。

# 利用步骤

1. 登录普通账号，截获 `/user/adv.php?action=modify` 的修改广告词请求。
2. 设置 `oldimg=inc/stopsqlin.php`、`img=1.txt`（两者不同即触发删除）。
3. 发送请求 → `../inc/stopsqlin.php` 被 unlink → 全局过滤失效，后续 POST 的尖括号不再被实体化。
4. 紧接着（间隔约 3s）在管理员会话中通过后台写配置接口写入 `<?php ...?>`（见关联的组合链卡）。

# PoC

```http
POST /user/adv.php?action=modify HTTP/1.1
Host: target
Cookie: UserName=<普通用户>; PHPSESSID=<session>
Content-Type: application/x-www-form-urlencoded
Content-Length: 112

adv=45645&advlink=%2Fzt%2Fshow.php%3Fid%3D1&company=%E6%96%B9%E6%B3%95&oldimg=inc/stopsqlin.php&img=1.txt&Submit22=%E4%BF%AE+%E6%94%B9
```

```php
// /user/adv.php 关键逻辑（原文截图）
query("update zzcms_textadv set adv='$adv',company='$company',advlink='$advlink',img='$img',passed=0 where username='".$_COOKIE["UserName"]."'");
if ($oldimg<>$img){
    $f="../$oldimg";
    if (file_exists($f)){
        unlink($f);        // oldimg=inc/stopsqlin.php -> 删除全局过滤脚本
    }
}
```

# 变体与关联

- [[web-php-zzcms-del-php-img-db-field-secondary-unlink]]：ZZCMS 另一处任意文件删除（`user/del.php` 按数据库 img 字段二次拼接 unlink，删 `install/install.lock` 走重装）——同 CMS 的「任意文件删除 → 删关键文件」常规路径；本卡是「删全局过滤脚本」的另类路径。
- [[web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal]]、[[web-generic-file-inclusion-whir-ezoffice-deletefile-traversal-delete]]、[[web-generic-file-inclusion-lmxcms-file-delete-fid-path-unlink]]：其他 CMS 任意文件删除（路径穿越 unlink）同类卡。
- [[web-generic-xss-zzcms-zt-show-user-content-stripfxg-stored]]：ZZCMS 存储型 XSS（content/stripfxg）；本卡删过滤脚本后尖括号可原样提交，是其可写性前提之一。
- [[web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass]] 与 stopsqlin 相关的过滤绕过卡；本卡用「删文件」直接解除过滤。
- 变体：任何「任意文件删除」都可考虑删过滤器/安全组件文件（`stopsqlin.php`、WAF include、`_security.php` 等）而不是只删安装锁；注意删除后副作用（登录失效、防护缺失）与删除时序。

# 检测与防御

- 检测：`/user/adv.php` 请求里 `oldimg` 含 `../`、绝对路径或指向 `inc/`、`install/` 等敏感目录；监控 `inc/stopsqlin.php` 等过滤脚本被 unlink；Web 进程对代码/配置目录有写删权限。
- 防御：`oldimg` 只允许白名单文件名/basename 后比对；删除前规范化路径并限制在上传目录内；上传/广告图片目录与代码、配置、过滤脚本目录分离权限；对关键文件做完整性监控与只读挂载；修复 CMS 的任意文件删除与全局过滤实现（用文件内函数而非可被删除的 include 文件做全局过滤）。
