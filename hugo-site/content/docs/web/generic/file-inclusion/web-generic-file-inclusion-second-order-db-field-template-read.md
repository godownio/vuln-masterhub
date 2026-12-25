---
id: web-generic-file-inclusion-second-order-db-field-template-read
title: 读点路径段取自数据库字段的二次任意文件读取：找同表未过滤 UPDATE 把模板字段写成 ../../index.php，再经 siteinfo.php 的 read_tpl 穿越读取（ZZCMS）
type: scenario
domain: web
path: web/generic/file-inclusion
technique: second-order-db-field-template-path-traversal-read
tags:
- php
- cms
- arbitrary-file-read
- path-traversal
- second-order
- database
- template
- code-audit
- admin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1083
  verified_at: '2026-12-12T17:39:34+08:00'
  notes: 已对照原文及全部20张图核对：read_tpl拼接sink、siteinfo.php数据流、admin/about_edit.php未过滤update、skin=../../index.php入库、read_tpl拼接template/red13/../../index.php读出index.php源码回显均与截图一致；共48处调用等细节一致；原文未标注zzcms受影响版本，未填；无CVE、无赛事名；同模式卡仅related不重复
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-second-order-db-field-template-read/
draft: false
kb_aliases:
- 二次任意文件读取
- 数据库字段路径穿越读取
- read_tpl 目录穿越
- 模板字段投毒文件读取
- ZZCMS 任意文件读取
- 先写库后读取的路径穿越
---

## 一句话结论

当文件读取 sink 的路径由「固定前缀 + 数据库字段」拼接、请求参数无法直接控制该路径段时，审计思路是沿数据流回推：先定位读点（ZZCMS 的 `one/siteinfo.php` 用 `Select * From zzcms_about where id='$info_id'` 取 `skin` 后调用 `read_tpl($skin)`），再全局搜索同表的写入语句，找到未过滤的 UPDATE/INSERT 参数（后台 `admin/about_edit.php` 的 `skin=$_POST['skin']`）把 `../../index.php` 持久化进该字段，最后重新请求读点，`file_get_contents` 拼出 `template/<siteskin>/../../index.php` 穿越读取任意文件并在页面回显源码。

## 原理

- **sink**：`inc/function.php` 的 `read_tpl($tpl)`：`global $siteskin; $fp=zzcmsroot."template/".$siteskin."/".$tpl; if (file_exists($fp)==false){die(...);} return file_get_contents($fp);`——路径 = 站点根 + `template/` + 全局皮肤目录 + 调用方传入的模板名，全程无 `..` 过滤与 `realpath` 基目录校验。
- **读点数据流**：`one/siteinfo.php` 中 `$info_id=$_REQUEST["id"]`（经 `checkid`）→ `query("Select * From zzcms_about where id='$info_id'")` → `$row=fetch_array($rs)` → `$skin=$row["skin"]`（空则回落 `siteinfo.htm`）→ `$strout=read_tpl($skin)`。也就是说，读点文件路径中的最后一段完全来自数据库行，`id` 决定取哪一行的 `skin`。
- **为什么需要「二次」**：`$skin` 不是请求参数，直接对 `siteinfo.php` 传参无法控制路径；但数据库字段只要存在任何**未过滤的写入接口**，攻击者就能先把穿越串「投毒」入库，再让读点消费——这是典型二次（存储型）路径穿越结构：写入阶段与触发阶段分离，触发请求本身看起来完全合法。
- **写入接口**：后台 `admin/about_edit.php` 中 `$skin = $_POST['skin']`、`$id = $_POST['id']`，`action=modify` 分支执行 `update zzcms_about set title='$title',content='$content',link='$link',skin='$skin',passed=1 where id='$id'`，`$skin` 未做任何 `..`/路径分隔符过滤，可原样入库 `../../index.php`。
- **穿越成立**：读取时 `$siteskin` 为当前模板目录（如 `red13`），拼接后为 `template/red13/../../index.php`，`file_exists` 判定存在后 `file_get_contents` 读出站点根 `index.php`；读到的 PHP 源码经 `str_replace` 占位替换后直接 `echo`，不会被执行，从而泄露源码/配置等任意文件内容。
- **挖掘方法本质**：sink 的可控性分析不能只看当前请求参数——「读点的路径段 ← query 结果 ← 同表写接口」构成了跨请求的数据流；正则扫 sink（Seay 等）误报多，只能当线索，需人工回推数据源并逐个筛选真正可控且无过滤的写语句。

## 触发条件

- 存在把数据库字段拼进文件读取路径的代码（本案例为模板/皮肤名 → `read_tpl`）。
- 同一张表存在未过滤 `..` 的写入接口；本案例该接口为后台功能（`admin/about_edit.php`，受后台会话与 `checkadminisdo` 权限约束——原文在本地环境带后台会话完成写库），若其它版本/场景有前台或低权限写入同字段的接口则条件更宽。
- 读点可按可控 id 选中被投毒的行（如 `id=1` 默认行），且拼接后的路径真实存在、`open_basedir` 等限制未拦截。
- 读取结果为回显（源码泄漏）或可经报错/DNS 等侧信道感知。

## 利用步骤

1. 审计 sink：正则扫描 `file_get_contents`/`readfile`/`fopen`，定位 `read_tpl`；确认路径由 `template/<siteskin>/<tpl>` 拼接，`$tpl` 来自调用方。
2. 找读点：搜索 `read_tpl(` 调用（本案例共 48 处），筛出实参来自 `query` 结果的行，如 `one/siteinfo.php` 的 `$skin=$row["skin"]`。
3. 找数据源表与写接口：全局搜索表名 `zzcms_about` 的 INSERT/UPDATE，找到 `admin/about_edit.php` 的 `update ... skin='$skin' ...`，确认 `$skin` 直接来自 `$_POST` 且无过滤。
4. 投毒：带后台会话 POST `action=modify&id=1&skin=../../index.php`（其余字段留空），SQL 执行后 `zzcms_about.skin` 变为 `../../index.php`。
5. 触发：请求 `GET /one/siteinfo.php?id=1`，`read_tpl` 拼出穿越路径并 `file_get_contents`，页面回显目标文件内容（本案例读出 `index.php` 源码）。
6. 换目标文件按需调整 `../` 层数（如 `../../inc/conn.php` 读数据库配置）。

## PoC

```http
# 1) 后台更新 about 内容，skin 字段投毒（需后台会话）
POST /admin/about_edit.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

action=modify&id=1&title=&content=&link=&skin=../../index.php&passed=1

# 2) 前台读点触发穿越读取
GET /one/siteinfo.php?id=1 HTTP/1.1
Host: <target>
```

关键代码（原文审计对象）：

```php
// inc/function.php
function read_tpl($tpl){
    global $siteskin;
    $fp=zzcmsroot."template/".$siteskin."/".$tpl;
    if (file_exists($fp)==false){die("$fp.模板文件不存在");}
    return file_get_contents($fp);
}

// admin/about_edit.php（action=modify）
$sql="update zzcms_about set title='$title',content='$content',link='$link',skin='$skin',passed=1 where id='$id'";

// one/siteinfo.php
$rs=query("Select * From zzcms_about where id='$info_id'");
$skin=$row["skin"];
$strout=read_tpl($skin);   // $skin = ../../index.php
```

注：后台写接口受管理员会话约束；原文调试环境带会话完成，未登录时页面为空不代表接口不可用。

## 变体与关联

- 同模式的删除变体：[[web-generic-file-inclusion-cms-image-url-second-order-unlink-delete]]（图片 URL 字段先入库后 `unlink` 二次任意文件删除）——原理同为「先持久化危险路径、再由另一功能消费」，本卡是「读取」sink 与后台 UPDATE 投毒的组合。
- 二次注入原理（数据库值被当作可信数据）：[[web-generic-sqli-second-order-injection]]。
- 数据库字段作路径段的其它案例：[[web-php-thinkphp51-words-import-file-get-contents-traversal-read]]（词库导入 `file_get_contents(ROOT_PATH.words)` 路径穿越）、[[web-generic-file-inclusion-extattrs-filename-traversal-download]]（记录字段 fileName 穿越下载）。
- 一次性直传参数的模板/文件读取穿越（无需二次）见 file-inclusion 目录各卡；审计工具（Seay 正则 sink 扫描）只能给线索，可控性需人工回溯，参见 RIPS source/sink 污点分析卡。
- 升级方向：若读取点被 `include`/`require` 消费而非 `file_get_contents`，同样的投毒路径可升级为文件包含 RCE；若能写字段为路径前缀（`$siteskin`），可读范围进一步扩大。

## 检测与防御

- **修复**：文件路径拼接后统一 `realpath()` 并校验前缀必须位于 `template/` 基目录内；拒绝含 `..`、绝对路径、空字节的字段值；模板/皮肤字段改为枚举白名单（只允许已存在的皮肤目录名）。
- **数据层**：数据库字段一律视为不可信输入；`UPDATE/INSERT` 使用参数化查询并对 `skin` 等路径型字段做格式校验（如 `^[a-zA-Z0-9_-]+$`）。
- **审计规则**：把「query 结果 → 路径拼接 → 文件函数」与「同表 INSERT/UPDATE 的可控字段」作为关联检索项；重点检查后台编辑类接口是否对路径型字段零校验。
- **运行检测**：`siteinfo.php` 等读点被遍历 id；响应回显 `<?php` 源码/`.env`/`config` 内容；数据库中模板/皮肤字段出现 `../` 或绝对路径；WAF 对后台表单中 `..` 序列告警。
- **加固**：`open_basedir` 限制文件读取范围；读源码类事件按源码泄露应急（轮换数据库/API 凭据）。
