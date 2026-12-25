---
id: web-php-rce-phpmywind-webconfig-number-varvalue-config-cache-injection
title: phpMyWind 5.5 后台「网站信息配置 → 增加新变量」：vartype=number 的 varvalue 未校验直接裸拼进 config.cache.php（单引号被 str_replace 去掉但数字分支不包引号），提交 1;phpinfo(); 生成 $cfg_shell = 1;phpinfo(); 触发代码执行
type: scenario
domain: web
path: web/php/rce
technique: phpmywind-webconfig-number-varvalue-config-cache-injection
tags:
- php
- cms
- phpmywind
- config-injection
- rce
- backend
- code-audit
- file-write
affected_versions: phpMyWind 5.5
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T22:02:11+08:00'
  notes: 已对照原文及图09/10核对：database_done.php 配置生成片段（str_replace 去单引号、number 分支裸拼 ${varname} = $vartmp、其他分支单引号包裹、Writef 写 config.cache.php）、web_config action=add 仅校验 varname 与 bool、表单 shell/1;phpinfo();/数字/基本设置、admin/web_config.php 输出 phpinfo 截图均一致；affected_versions=phpMyWind 5.5 取自原文标题；无 CVE。
url: /docs/web/php/rce/web-php-rce-phpmywind-webconfig-number-varvalue-config-cache-injection/
draft: false
kb_aliases:
- phpMyWind 配置变量注入
- phpMyWind web_config 代码注入
- config.cache.php 注入
- phpMyWind number 变量 RCE
- 增加新变量 getshell
- phpMyWind 二次写配置
---

## 一句话结论

phpMyWind 5.5 后台 `admin/web_config.php` 的 `action=add` 对变量名做了 `[a-z_]` 校验、对 bool 类型校验了取值必须是 Y/N，却对 `vartype=number` 的 `varvalue` 不做任何校验；该值入库后由配置生成逻辑（`database_done.php` 的 `WriteConfig` 片段）拼进 `include/config.cache.php`：先 `str_replace("'", '', ...)` 去掉单引号，number 分支直接写 `\${varname} = <varvalue>;`（不带引号包裹）。于是新增一个值填 `1;phpinfo();` 的数字变量后，生成的配置文件里出现 `$cfg_shell = 1;phpinfo();`，任意加载 `config.cache.php` 的页面（提交后回到的 `admin/web_config.php` 即触发）执行代码。

## 原理

- **配置生成代码**（原文在 `admin/database_done.php` 的 `if($conftb == 1)` 分支中贴出，末尾 `Writef($config_cache,$str)` 写 `PHPMYWIND_INC.'/config.cache.php'`）：
  ```php
  $config_cache = PHPMYWIND_INC.'/config.cache.php';
  $str = '<?php   if(!defined(\'IN_PHPMYWIND\')) exit(\'Request Error!\');'."\r\n\r\n";
  ... SELECT varname,vartype,varvalue,vargroup FROM `#@__webconfig` ORDER BY orderid ASC ...
  while($row = $dosql->GetArray())
  {
      $vartmp = str_replace("'", '', $row['varvalue']);      // 强制去掉单引号
      if(substr($vartmp, -1) == '\\') { $vartmp = substr($vartmp,1,-1); }  // 去掉末尾 /
      if($row['vartype'] == 'number')
      {
          if($row['varvalue'] == '') { $vartmp = 0; }
          $str .= "\${$row['varname']} = ".$vartmp.";\r\n";    // number：无引号裸拼
      }
      else
      {
          $str .= "\${$row['varname']} = '".$vartmp."';\r\n";  // 字符串：单引号包裹
      }
  }
  $str .= '?>';
  Writef($config_cache,$str);
  ```
- **为什么单引号被删没挡住**：字符串（非 number）分支把值放进单引号里，而值中的单引号都被 `str_replace` 删掉，无法闭合逃逸；但 number 分支的值是**裸拼**的、不包引号，无需任何引号就能追加 PHP 语句。
- **写入入口**（`admin/web_config.php` `action=add`）：
  - `if($varname == '' || preg_match('/[^a-z_]/', $varname))` 拒绝非法变量名；然后 `$varname = 'cfg_'.$varname;`；
  - 只对 bool 做了值校验：`if($vartype=='bool' && ($varvalue!='Y' && $varvalue!='N'))` 退出——**没有**对 number 类型做同样的“必须纯数字”校验（原文：“对布尔类型做了限制，却没有…对 number 限制”）；
  - INSERT 进 `#@__webconfig`，随后 `WriteConfig();` 重新生成 `config.cache.php`。
- **触发**：`config.cache.php` 会被后台/前台页面 include；提交后回到 `admin/web_config.php` 即执行（原文截图 10 显示该页面直接输出 phpinfo）。
- 值 `1;phpinfo();` 不含单引号，能通过 SQL 的 `'$varvalue'` 单引号拼接，也能通过生成时的 `str_replace`。

## 触发条件

- phpMyWind 5.5 后台管理员会话（或 CSRF 借管理员会话，后台接口无 CSRF 防护）。
- 后台「网站信息配置 → 增加新变量」功能可用（`admin/web_config.php`）。
- `include/config.cache.php` 可由 `WriteConfig`/`Writef` 写入（正常安装可写）。
- 之后任何加载 config.cache.php 的页面都会执行注入语句。

## 利用步骤

1. 打开后台 `admin/web_config.php` 的「网站信息配置 → 增加新变量」。
2. 变量名称填 `shell`（系统自动加 `cfg_` 前缀 → `cfg_shell`）；参数说明任意；变量值填 `1;phpinfo();`；变量类型选“数字”；所属组任意（原文“基本设置”）。
3. 提交（action=add）→ INSERT 入库 → WriteConfig 生成 config.cache.php，其中出现 `$cfg_shell = 1;phpinfo();`。
4. 页面重新加载 config.cache.php → phpinfo 弹出（原文截图）；把 `phpinfo()` 换成任意代码/一句话即可 getshell。

## PoC

```text
# 后台「网站信息配置 → 增加新变量」表单（admin/web_config.php, action=add）
变量名称: shell
参数说明: xxxx
变量值:   1;phpinfo();
变量类型: 数字
所属组:   基本设置
```

生成的 `include/config.cache.php` 片段：

```php
$cfg_shell = 1;phpinfo();
```

## 变体与关联

- 同 CMS 另一处 Writef 写入（jsonStr 任意内容写 auth 缓存）：`web-php-rce-phpmywind-ajax-updataauth-writef-auth-cache-webshell`。
- 同类“后台配置值拼进 PHP 配置文件 → RCE”：`web-php-rce-74cms-site-domain-config-var-export-injection`、`web-php-rce-foxcms-sitemap-config-write-include-rce`、`web-php-rce-var-export-stripslashes-config-injection`、`web-php-rce-nzcms-wxpay-config-const-injection-webshell`。
- 同 CMS eval 卡：`web-php-rce-phpmywind-string2array-attrstr-eval-attrid`。
- 变体：其它未做类型白名单的配置项/变量类型同样可试；`str_replace` 删引号只挡住字符串分支，number 分支裸拼才是突破口。

## 检测与防御

- 修复：对 number 类型 `varvalue` 做 `is_numeric`/数值白名单；配置生成改用 `var_export` 等方式编码；禁止把用户输入裸拼进 PHP 配置文件。
- 检测：`webconfig` 表中 `varvalue` 含 `;`、`(`、`$`、`phpinfo` 等非数字字符；`config.cache.php` 出现非 `= 数字;` 形态的行；`vartype=number` 的请求里 varvalue 不是纯数字。
- 加固：后台接口加 CSRF token；配置文件哈希基线对比；配置目录不可写或移出 Web 根。
