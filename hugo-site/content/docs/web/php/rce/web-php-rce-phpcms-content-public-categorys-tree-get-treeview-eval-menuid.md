---
id: web-php-rce-phpcms-content-public-categorys-tree-get-treeview-eval-menuid
title: PHPCMS v9.5.8 后台低权限 getshell：content.php 的 public_categorys / public_sub_categorys 把 $_GET['menuid'] 传入 tree::get_treeview，eval 双引号字符串内代码注入执行任意 PHP
type: scenario
domain: web
path: web/php/rce
technique: phpcms-content-public-categorys-tree-get-treeview-eval-injection
tags:
- php
- phpcms
- cms
- rce
- eval
- code-injection
- admin
- tree
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: PHPCMS v9.5.8（原文标题及正文所述版本；官方已修复）
verification:
  verified_by: verifier-V1522
  verified_at: '2026-12-22T10:20:27+08:00'
  notes: 已对照原文核对：content.php 的 public_categorys/public_sub_categorys 将 menuid 作为 strs 传入 tree.class.php get_treeview，eval 双引号拼串分支（有子节点走 str2、无子节点走 str）与原文代码一致；修复为两函数首行 intval(menuid) 与原文一致；原文未给文字 PoC（仅截图未本地化），卡片已注明；affected_versions 按原文标题及正文所述版本 v9.5.8 设置（官方已修复）；6 张外链图未下载，依据正文文字核对；dedup 无同 CVE/同 sink 候选，new 成立。
url: /docs/web/php/rce/web-php-rce-phpcms-content-public-categorys-tree-get-treeview-eval-menuid/
draft: false
kb_aliases:
- PHPCMS v9.5.8 后台 getshell
- public_categorys menuid eval
- tree::get_treeview eval 注入
- get_treeview 代码执行
- PHPCMS 后台低权限拿 shell
- menuid 未 intval
---

## 一句话结论

PHPCMS v9.5.8 后台 `phpcms/modules/content/content.php` 的 `public_categorys()`（及 `public_sub_categorys()`）把请求参数 `$_GET['menuid']` 原样作为 `$strs` 传给 `phpcms/libs/classes/tree.class.php` 的 `get_treeview()`；该函数在 `eval("\$nstr = \"$str\";")`（或 `$str2` 分支）里把 `$str` 直接拼进双引号字符串再 eval，攻击者只要在 `menuid` 里闭合双引号并注入 PHP 代码，就能以低权限后台账号执行任意代码拿 shell；官方修复是在这两个函数首行加 `$_GET['menuid'] = intval($_GET['menuid']);`。

## 原理

- **入口**：`phpcms/modules/content/content.php` 的 `public_categorys()`。函数里根据 `$from` 走 switch 构造 `$categorys` 数组；原文指出“$from 无论是什么值，$strs 一定会存在 `$_GET['menuid']` 这个变量的值”，随后调用 `$tree->get_treeview(...)`，把 `$strs` 作为 `$str`/`$str2` 传入。
- **sink**：`phpcms/libs/classes/tree.class.php::get_treeview()`：
  ```php
  if($this->get_child($id)){
      eval("\$nstr = \"$str2\";");
      $this->str .= $nstr;
      if($showlevel == 0 || ($showlevel > 0 && $showlevel > $currentlevel)) {
          $this->get_treeview($id, $effected_id, $str, $str2, $showlevel, $style, $currentlevel+1, TRUE);
      } elseif($showlevel > 0 && $showlevel == $currentlevel) {
          $this->str .= $placeholder;
      }
  } else {
      eval("\$nstr = \"$str\";");
      $this->str .= $nstr;
  }
  ```
  代码把 `$str`/`$str2` 嵌进双引号字符串再 `eval`：只要 `$str` 中含双引号 `"` 就能闭合字符串，后面的内容成为 PHP 代码执行。是否有子节点决定走 `$str2` 还是 `$str` 分支（原文：“如果不是子样式表，将会通过 eval 去执行 $str2，如果是子样式表，则会执行 $str，也就是一定会执行包含恶意代码的字符串”）。
- **为什么低权限可打**：`public_categorys` / `public_sub_categorys` 属于 content 模块的后台方法，有后台会话（低权限账号）即可访问；参数 `menuid` 未经任何过滤直接流入 eval。原文标题“后台两个低权限拿 shell”即指这两个函数。
- **修复**：升级官方已修复版本；或无法升级时在 `public_categorys` 和 `public_sub_categorys` 两个函数的第一行加 `$_GET['menuid'] = intval($_GET['menuid']);`。

## 触发条件

- 目标为 PHPCMS v9.5.8（原文版本；官方已修复）。
- 拥有后台会话（低权限后台账号即可）。
- `menuid` 参数可控且未被 intval/过滤。

## 利用步骤

1. 登录后台（低权限账号），访问 content 模块 `public_categorys`（或 `public_sub_categorys`）对应 URL（原文 PoC 的 URL 在截图中，正文未给出文字）。
2. 在 `menuid` 参数中闭合 `eval` 的双引号字符串并注入 PHP 代码（原文 PoC 在截图中，未给出文字）。
3. 代码执行，写入 webshell 或直接执行命令。

## PoC

原文未给出文字 PoC（PoC 截图未本地化）。关键代码与数据流：

```php
// phpcms/libs/classes/tree.class.php :: get_treeview()
if($this->get_child($id)){
    eval("\$nstr = \"$str2\";");
    $this->str .= $nstr;
    ...
} else {
    eval("\$nstr = \"$str\";");
    $this->str .= $nstr;
}
```

修复：

```php
// phpcms/modules/content/content.php :: public_categorys / public_sub_categorys 第一行
$_GET['menuid'] = intval($_GET['menuid']);
```

说明：PoC 形如 `menuid=<闭合双引号 + PHP 代码>`（原文未给文字）。

## 变体与关联

- 同族 PHPCMS RCE 卡：[[web-php-rce-phpcms-block-template-cache-write-include]]（后台 block 模板写缓存 include）、[[web-php-rce-phpcms-category-page-template-traversal-compile-include]]（栏目 page_template 路径穿越编译 include）、[[web-php-rce-phpcms2008-type-template-tag-code-injection]]（PHPCMS 2008 `/type.php` 模板代码注入 CVE-2018-19127）。
- 变体：同族 eval 拼串注入（`eval("\$x = \"$input\";")`）在 PHP 代码里很常见，输入闭合双引号即可注入；修复一律先 intval/转义再使用。
- 边界：已修复版本、或 `menuid` 被 intval/白名单约束后失效。

## 检测与防御

- 修复：升级官方版本；临时修复在两个函数首行 `$_GET['menuid'] = intval($_GET['menuid']);`。
- 防御：不要用 eval 构造字符串，改用数组/模板输出并转义；所有进入 eval 的变量必须白名单/强类型。
- 检测：`menuid` 参数含引号、`$`、`(`、`;` 等字符；后台 content 模块 `public_categorys`/`public_sub_categorys` 请求；Web 目录新增 PHP 文件。
