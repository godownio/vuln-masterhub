---
id: web-php-rce-cmseasy-language-admin-add-action-array-injection
title: CmsEasy 后台语言包 add_action 把键值插入语言 PHP 数组：破坏字符串与数组语法注入代码 RCE
type: scenario
domain: web
path: web/php/rce
technique: cms-language-file-code-injection
tags:
- web
- php
- cmseasy
- rce
- code-injection
- file-write
severity: high
confidence: low
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V880
  verified_at: '2026-11-17T00:44:28+08:00'
  notes: 已对照原文正文核对（本篇0张本地图片，正文截图均为外链OSS未下载，无法读取原图）；str_replace(');',"\n".$replace.');')、); 导致单引号逃逸、配合逗号与/*维持语法、'成功拼接'均与原文一致；未验证点：完整注入载荷、语言文件被 include 的触发时机、最终RCE执行截图均在缺失的外链图中，confidence=low 依据成立；原文无受影响版本
url: /docs/web/php/rce/web-php-rce-cmseasy-language-admin-add-action-array-injection/
draft: false
kb_aliases:
- CmsEasy 语言包写入 getshell
- language_admin add_action 代码注入
- 语言文件 数组逃逸 注入
---

## 一句话结论

CmsEasy 后台语言包管理的 `add_action` 把用户提交的键值通过 `str_replace(');', "\n".$replace.');', $content)` 插入到语言包 PHP 文件的数组闭合处；构造替换内容破坏原字符串与数组语法（利用 `);` 造成的引号逃逸，配合逗号与块注释），可把任意 PHP 代码写进被应用加载的语言文件，访问该文件即执行。

## 原理

- 语言包文件是 `<?php return array(...);` 形式的 PHP 源码，应用在渲染时 include 它。管理端允许为某个语言包（如 id=1 的中文包）添加键值，服务端把新条目字符串替换到文件中的 `);` 之前。
- 插入逻辑用字符串替换而非序列化：`$content = str_replace(');', "\n".$replace.');', $content);`。只要 `$replace` 中含有能改变语法结构的字节，插入点前后的引号/括号配对就可能被破坏。
- 表单输入会做转义与 HTML 实体处理，常规的引号注入被挡；但作者在反复插入中发现，先前拼接的 `);` 会令中间某个单引号逃出字符串上下文，于是借助逗号补齐数组元素分隔、用 `/*` 注释掉剩余部分，使最终文件仍是合法 PHP 且包含攻击者代码。
- 语言包随后被前台/后台渲染流程包含，攻击者代码随之执行。

## 触发条件

- 拥有 CmsEasy 后台管理员权限（语言包管理菜单可访问）。
- 目标语言包对应的 PHP 文件可写、且插入逻辑使用上述 `);` 字符串替换方式。
- 被写入的语言包会被应用加载（登录页/前台渲染即可能触发）。

## 利用步骤

1. 登录后台，进入语言包管理，对 id=1 的中文语言包调用 `add_action` 添加键值。
2. 先正常插入一条观察文件结构与报错；再按文章思路去掉原有 `);` 后重新插入，利用返回的语法错误判断引号逃逸位置。
3. 构造替换内容：用 `);` 等字符闭合/跳出原字符串，用 `,` 补齐数组项分隔，用 `/*` 注释后续原内容，插入 PHP 代码（如 `phpinfo()` 或一句话）。
4. 提交后访问语言包文件路径（或触发加载该语言包的页面），确认代码执行。

## PoC

无完整 PoC（原文关键载荷在未随文下载的外链截图中，正文仅给出替换逻辑与思路）。核心服务端逻辑：

```php
$content = str_replace(');', "\n" . $replace . ');', $content);
```

示意性构造目标（实际字节需按目标文件当前内容调整）：

```text
合法数组:   <?php return array('a'=>'1');
插入破坏:   ... 'a'=>'1'<攻击者内容>);  -> 用 , 与 /* 维持语法
```

## 变体与关联

- 同族：ZhiCms/TuziCMS 后台设置写入 config.php、SeaCMS 水印设置写配置、XunRuiCMS cron 配置写入——均为「后台配置值拼接进 PHP 源码，闭合引号注入代码」。
- 与本篇前台 `crossall` execsql SQL 注入可组成「SQLi 取管理员哈希 → 登录后台 → 语言包写入 RCE」链。
- 边界：若语言包写入改为 `var_export`/序列化并对引号正确转义，此手法失效；仅后台管理员可用。

## 检测与防御

- 语言包文件与其它 PHP 源码文件的写入应使用 `var_export` 等安全序列化，或写入独立数据文件而非 PHP 源码。
- 对后台提交值做白名单字符校验；文件写入后校验语法；语言包目录禁止外部直接访问。
- 检测：语言包 PHP 文件出现 `phpinfo`、`eval`、`system`、`assert` 等函数调用或被文件监控改动；后台 add_action 请求携带 `);`、`/*`、`<?php` 等特征串。
