---
id: web-php-rce-jms-install-prefix-config-injection
title: 金微手机商城 install.php 表前缀未过滤写入 config.php：JSON 逃逸闭合后注入 PHP 代码执行
type: scenario
domain: web
path: web/php/rce
technique: php-installer-prefix-config-code-injection
tags:
- php
- rce
- installer
- config-injection
- code-injection
- json-bypass
- jms
- file-write
cve: []
severity: critical
confidence: low
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V951
  verified_at: '2026-11-18T04:37:37+08:00'
  notes: 已对照原文正文核对：install.php 中 $n[5] 表前缀未过滤直接拼入 file_put_contents 写 config.php 的单引号字符串，原文 payload '; phpinfo();// 与 json_decode 绕过 payload \"}} '; phpinfo();// 及访问 config.php 成功的文字描述均一致；rename(install.php,install.bak) 自我改名、V0.3.7 版本与原文一致。限制：本文 32 张外链图（www.gxzhang.cn）全部失效未落盘，无法核对图片；完整请求字段与封装方式原文未给出（PoC 为按源码结构复原）；未复现。confidence 维持 low。
url: /docs/web/php/rce/web-php-rce-jms-install-prefix-config-injection/
draft: false
kb_aliases:
- 金微手机商城安装 getshell
- install.php 表前缀代码注入
- config.php 写入 phpinfo
- json_decode 逃逸写配置
- Jms 安装向导 RCE
---

## 一句话结论

金微手机商城 V0.3.7 的 `install.php` 把安装表单数组 `$n` 中的数据库参数（含未做任何过滤的表前缀 `$n[5]`）直接拼接进 PHP 单引号字符串，再用 `file_put_contents` 写入 `config.php`；在表前缀中闭合单引号即可把 `phpinfo()`/任意 PHP 语句注入配置文件，安装完成前访问 `config.php` 即执行；当参数先被封装为 JSON 再经 `json_decode` 还原时，可用 `\"}}` 提前闭合 JSON 字符串与对象绕过解析限制。

## 原理

- `install.php` 收集安装表单参数到数组 `$n`：`$n[1]`~`$n[4]` 为数据库 host/user/pass/name，`$n[5]` 为表前缀，`$n[9]` 为站点 URL。源码片段：
  ```php
  file_put_contents('config.php','<?php'.PHP_EOL.'$cfg=\'{"DB":{"host":"'.$n[1].'","user":"'.$n[2].'","pass":"'.$n[3].'","name":"'.$n[4].'","pre":"'.$n[5].'"},"An":"金微手机商城","Aw":"'.str_replace("/","\\/",$n[9]).
  ```
  `$n[5]` 被直接放进 `"pre":"..."` 这个 JSON 双引号值中，没有 `addslashes`、`htmlspecialchars` 或白名单校验。
- PHP 单引号字符串只认 `\\` 与 `\'` 两种转义，`$n[5]` 里出现单引号即可闭合字符串：填 `'; phpinfo();//`，生成文件形如
  ```php
  $cfg='{"DB":{...,"pre":"'; phpinfo();//"},"An":...';
  ```
  第一个 `'` 结束 `$cfg` 赋值，`phpinfo()` 成为独立语句执行，`//` 把剩余内容注释掉。文件本身仍是合法 PHP，访问 `/config.php` 即触发。
- 第二个限制是 JSON 解析：安装参数可能先拼成 JSON 字符串，经 `json_decode($m)` 还原成 `$n` 后才写入配置。直接带单引号会破坏 JSON 导致解析失败，因此 payload 需要先闭合 JSON 结构：`\"}}` 在 JSON 中表示字面量双引号，解码后 `$n[5]` 以 `"` 开头，写入 `config.php` 时该双引号闭合 `"pre":"` 的值，`}}` 闭合内层与 `DB` 外层对象，随后的 `'` 再闭合 PHP 字符串，`phpinfo();//` 执行。
- 该安装脚本在安装完成后执行 `rename("install.php","install.bak")` 自我改名，所以注入窗口是“安装流程尚未完成”（或 `install.bak` 仍可访问/被恢复）的时间段；审计调试时该行常被注释掉。

## 触发条件

1. 目标为使用该安装向导的金微手机商城 V0.3.7。
2. `install.php` 可访问且安装流程未结束（或 `install.bak` 可重新访问、可恢复为 `install.php`）。
3. 安装参数直接拼进配置文件字符串，没有转义；参数若经 `json_decode` 封装，需要 JSON 闭合变体。
4. `config.php` 位于 Web 根目录且可直接请求（或能被包含执行）。

## 利用步骤

1. 访问 `/install.php`，填写数据库连接参数，表前缀字段填注入 payload。
2. 表单直接进入拼接逻辑时用：`'; phpinfo();//`。
3. 参数经 JSON 封装/`json_decode` 时用：`\"}} '; phpinfo();//`（按 JSON 字符串规则转义后提交）。
4. 提交安装请求，脚本把 payload 写入 `config.php`。
5. 请求 `/config.php`，出现 `phpinfo()` 输出即代码执行成立；把 `phpinfo()` 换成 `system($_GET['c'])`、写文件函数或一句话木马即可 getshell。
6. 若安装流程会被中断报错，可先让脚本完成 `config.php` 写入再访问。

## PoC

```text
# 直接拼接场景的表前缀值
'; phpinfo();//

# 参数先经 json_decode 的场景，JSON 中的字段值
"\"}} '; phpinfo();//"

# 生成的 config.php 关键片段
$cfg='{"DB":{...,"pre":""}} '; phpinfo();//"...

# 触发
GET /config.php
```

完整原始请求的字段名与封装方式未能还原，以上按源码结构给出；实际利用时按目标安装表单的参数名（数组下标 1~9 对应的输入项）调整。

## 变体与关联

- 同属“安装向导把不可信参数当代码写进配置文件”的通用模式：任意进入 `file_put_contents` 配置模板的参数（库名、表前缀、站点 URL、管理员名）都可作为注入点。
- JSON 封装场景下，`\"}}` 提前闭合字符串/对象是通用绕过技巧，其他把表单值嵌入 JSON 再解码的安装/配置流程同样适用。
- 该产品 `admin.php`/`common.php` 的 `Dec()`（json_decode）与 `Rpl()` 字符过滤是同一套编码体系；但过滤只针对字符内容，不能阻止配置写入阶段的代码注入。
- 删除安装锁触发重装的组合链：任意文件删除删除 `install.lock` 后可重跑安装向导，扩大攻击窗口。

## 检测与防御

- 安装完成后立即删除或禁止访问 `install.php`/`install.bak`，安装入口强制检查锁文件。
- 写配置使用 `var_export($value, true)`、参数化模板或白名单（表前缀只允许 `[A-Za-z0-9_]+`），禁止单引号字符串拼接。
- `config.php` 放在 Web 根目录外，或用 Web 服务器规则禁止直接访问配置文件。
- 审计搜索 `file_put_contents` 与 `$n[`/`$_POST` 拼接的配置写入点，以及安装目录的访问控制。
- 监控 Web 目录中 `config.php` 的创建/修改与异常内容（`phpinfo`、`eval`、`system`、闭合引号、`}}`），安装接口参数中出现引号与 JSON 闭合符号时告警。
