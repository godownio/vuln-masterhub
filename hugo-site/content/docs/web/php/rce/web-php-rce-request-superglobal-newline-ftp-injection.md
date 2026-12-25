---
id: web-php-rce-request-superglobal-newline-ftp-injection
title: 只过滤 $_GET/$_POST/$_COOKIE 却用 $_REQUEST 取值：intval 校验通过但 $_REQUEST 保留原始换行，拼进 FTP 命令造成协议命令注入
type: scenario
domain: web
path: web/php/rce
technique: superglobal-request-unfiltered-newline-command-injection
tags:
- php
- request
- newline-injection
- protocol-injection
- filter-bypass
- ftp
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:33+08:00'
  notes: 已对照原文与图片核对 $_REQUEST 未过滤副本与换行注入 MODE；未实测 FTP 交互
url: /docs/web/php/rce/web-php-rce-request-superglobal-newline-ftp-injection/
draft: false
kb_aliases:
- $_REQUEST 绕过过滤
- intval 后 $_REQUEST 原始值
- FTP 命令注入
- 换行注入 MODE 命令
- 过滤超全局遗漏 REQUEST
---

## 一句话结论

代码在 `cleanInput()` 里对 `$_GET`、`$_POST`、`$_COOKIE` 全部 `array_map('intval', ...)`，但业务流程直接读取 `$_REQUEST['mode']`。`$_REQUEST` 是独立副本，未被 intval 处理，保留原始字符串；`mode=1%0a%0dDELETE%20test.file` 能通过 `$mode == 1` 的松散比较（前导数字 1），而 `$_REQUEST['mode']` 中的 CRLF 被拼进 `fputs($sock, "MODE $mode\n")`，向 FTP 连接注入额外命令。

## 原理

- PHP 的 `$_REQUEST` 是请求参数的独立合并数组（受 `request_order` 影响），修改 `$_GET/$_POST/$_COOKIE` 不会同步修改 `$_REQUEST`，反之亦然。
- `intval("1\n\rDELETE test.file")` 返回 1，因此「过滤后的数组」里的 mode 变成 1；但代码取的是 `$_REQUEST['mode']`，其值为原始字符串。
- `$mode == 1` 松散比较：字符串按前导数字转数值，`"1\n\rDELETE..."` → 1，判断通过。
- `fputs($this->sock, "MODE $mode\n")` 中 `$mode` 含 `\n\r`，在 FTP 协议里换行即命令分隔符，`DELETE test.file` 成为第二条命令，实现命令注入（可删除/重命名/传输任意文件）。
- 同类：只过滤部分来源数组、却在其它位置用未过滤副本（`$_REQUEST`、`$HTTP_RAW_POST_DATA`、原始输入流）取值的「过滤遗漏副本」问题。

## 触发条件

- 应用依赖 `$_REQUEST` 或其它未同步过滤的输入副本。
- 值随后被拼进换行分隔的协议（FTP/SMTP/HTTP 头/命令）中。
- 松散比较或 `intval` 只校验前缀，允许尾随控制字符。

## 利用步骤

1. 确认代码对 `$_GET/$_POST/$_COOKIE` 做了 intval，但目标参数从 `$_REQUEST` 读取。
2. 提交 `?mode=1%0a%0dDELETE%20test.file`：intval 侧得到 1，`$_REQUEST` 侧保留换行与原命令。
3. 服务端向 FTP 写 `MODE 1\n\rDELETE test.file\n`，第二条命令被执行。
4. 可替换为 `STOR`/`RETR` 读写文件、`SITE` 等命令，扩大影响。

## PoC

```php
class FTP {
  public function __construct($host,$port,$user,$pass) {
    $this->sock = fsockopen($host,$port);
    $this->login($user,$pass);
    $this->cleanInput();                    // $_GET/$_POST/$_COOKIE 全 intval
    $this->mode($_REQUEST['mode']);         // 但这里用未过滤的 $_REQUEST
  }
  public function mode($mode) {
    if ($mode == 1 || $mode == 2 || $mode == 3) {
      fputs($this->sock, "MODE $mode\n");   // 换行注入
    }
  }
}
```

```http
GET /?mode=1%0a%0dDELETE%20test.file HTTP/1.1
Host: target
```

## 变体与关联

- 变体：`$_REQUEST` 受 `request_order` 影响，GET/POST 同名参数可造成「过滤读一个、业务读另一个」的遮蔽（另有同名参数遮蔽卡）。
- 关联：HTTP 头 CRLF 注入、SMTP/FTP 协议注入、命令拼接换行注入。
- 防御：统一在入口做过滤并对所有使用点使用同一份过滤后数据；不用 `$_REQUEST`；对进入协议命令的参数做字符白名单（禁止 CR/LF）与强类型校验。

## 检测与防御

- 检测：参数值含 `%0a`/`%0d` 或可见换行；同一参数在过滤数组与 `$_REQUEST` 中值不一致；协议客户端出现多余命令。
- 防御：`$_REQUEST` 弃用；过滤后使用局部变量；对协议参数做严格正则与类型转换；比较使用 `===`。
