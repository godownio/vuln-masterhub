---
id: web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass
title: 任意文件下载只黑名单 strstr($f,'../') 却在 readfile 前自拼 .. 前缀：传绝对路径 /home12/... 让前缀归一回站点目录，绕过过滤读源码与数据库配置
type: scenario
domain: web
path: web/generic/file-inclusion
technique: download-strstr-dotdot-blacklist-absolute-path-normalize-bypass
tags:
- php
- file-download
- arbitrary-file-read
- blacklist-bypass
- path-normalization
- source-disclosure
- credential-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V964
  verified_at: '2026-11-18T08:37:27+08:00'
  notes: 已对照原文全文与图01-06核对：Goby 显示 PHP 5.3.2/Apache 2.2.31（正文另写 2.2.3）、funn/index.php 源码含 comane.inc 与 home12/login、FOFA 旁站、index.php include 结构、phpMyAdmin secure_file_priv 为空、a_users admin type 改 1 均与原文一致；末尾 download.php 源码 strstr($f,'../') + dirname/basename + readfile("..$ts1/$ts2") 与卡内 PoC 一致，f=/home12/9847/service.php、f=/home12/include.inc 成功读源码/数据库配置（arco/su3cl3/mdn）与原文一致，f=/etc/passwd 空白、含 ../ 被 exit 亦一致。修正：原文 /home12/database.inc 尝试为空，凭据实际来自 /home12/include.inc，已在原理中如实标注。dedup 候选均为 related（直接下载/后台下载/其他遍历），非同一条链。无组件受影响版本语义。未验证点：未复现；“..”归一依赖 cwd，原文未解释 /etc/passwd 空白原因。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass/
draft: false
kb_aliases:
- download.php?f= 任意文件下载
- strstr($f,"../") 绕过
- 绝对路径绕过 ../ 黑名单
- readfile 前缀 .. 归一化
- 文件下载读 database.inc
---

## 一句话结论

下载页 `download.php?f=` 的源码是 `if (strstr($f,"../")) exit(); else { $ts1=dirname($f); $ts2=basename($f); @readfile("..$ts1/$ts2"); }`：黑名单只拦用户输入里的 `../`，而真正读取时服务端自己拼了一个 `..` 前缀。因此不传任何 `../`、直接传绝对路径（如 `f=/home12/9847/service.php`、`f=/home12/include.inc`）即可通过检查，`..`+绝对目录名 组成的相对路径在实际 cwd 下归一化回同一位置，读到站点源码与 `database.inc` 中的数据库账号口令，为 phpMyAdmin 登录和后续 getshell 提供凭据。

## 原理

- **过滤与使用点不一致**：`strstr($f,"../")` 检查的是原始参数，命中即 `exit()`；但后续 `readfile("..$ts1/$ts2")` 会在 `dirname($f)` 前再拼一个 `..`。攻击者无需自己写穿越序列，穿越由服务端代码“代劳”。
- **绝对路径的归一化**：传 `f=/home12/9847/service.php` 时 `dirname` 为 `/home12/9847`、`basename` 为 `service.php`，拼接得到 `../home12/9847/service.php`。若 PHP 进程 cwd 为站点根 `/home12`（或该相对路径可解析到目标），`..` 先退到 `/`，再进入 `home12/9847`，最终打开的就是原绝对路径文件；传 `f=/etc/passwd` 得到 `../etc/passwd`，在原文环境返回空白（`@` 抑制了错误，路径/权限不满足），说明该技巧依赖 cwd 与目标文件位置，但对站点目录内的文件稳定可用。
- **为什么能读到配置**：下载参数直接进 `readfile` 且无白名单，站点是传统 PHP 结构（`index.php` include `database.inc`）；原文先试 `/home12/database.inc` 为空，随后 `/home12/include.inc` 被读出，`$userName/$passWord/$dbName` 明文暴露，攻击者用它登录 phpMyAdmin，再尝试 outfile/日志写 shell。
- **同类过滤的通用教训**：只检查输入是否包含 `../` 而不检查最终解析路径（realpath/规范化后前缀）时，绝对路径、编码、服务端自拼前缀、符号链接等都可能绕过。

## 触发条件

- 下载/预览接口把用户参数交给 `readfile`/`file_get_contents` 等文件函数，且只做 `../` 字符串黑名单。
- 服务端代码在拼接时自行添加 `..` 或相对前缀；进程 cwd 与站点目录布局使绝对路径能被归一化解析（原文环境成立）。
- 目标文件对 Web 进程可读（站点源码、`database.inc`、`config.inc.php` 等）。
- 已知或可推断站点根目录/文件绝对路径（目录扫描、报错、已知目录名）。

## 利用步骤

1. 探测参数行为：`download.php?f=` 空值、`f=qqq`、`f=/etc/passwd`、`f=../../../../etc/passwd`，观察下载/空白/报错差异，确认 `../` 被拦而绝对路径被处理。
2. 从目录扫描/页面链接得到站点目录名与文件路径（如 `/home12/9847/service.php`），直接 `f=/home12/9847/service.php` 下载源码。
3. 依据源码中的 `include('database.inc')` 等线索，尝试 `f=/home12/database.inc`、`f=/home12/include.inc` 等同目录/包含目录文件，拿到数据库配置（原文拿到 `arco/su3cl3/mdn`）。
4. 用凭据登录 phpMyAdmin；若数据库权限不足（只有 CREATE TEMPORARY TABLES/LOCK TABLES，无 FILE/SUPER），继续从源码审计/上传/包含等方向 getshell。
5. 若绝对路径未知，可结合报错、`phpinfo`、目录扫描、`strings` 分析下载到的二进制文件等手段补充路径信息。

## PoC

有漏洞源码（原文贴出的主要逻辑）：

```php
<?
    include('database.inc');
    if (strstr($f , "../")) exit();
    else:
        $ts1 = dirname($f);
        $ts2 = basename($f);
        @readfile("..$ts1/$ts2");
    endif;
?>
```

绕过请求：

```http
GET /include/download.php?f=/home12/9847/service.php HTTP/1.1
Host: target
```

```http
GET /include/download.php?f=/home12/include.inc HTTP/1.1
Host: target
```

被拦的请求（页面空白/直接退出）：

```http
GET /include/download.php?f=../../../../etc/passwd HTTP/1.1
Host: target
```

拿到的数据库配置（示例格式）：

```php
$sqlServerIp = 'localhost';
$userName = 'arco';
$passWord = 'su3cl3';
$dbName = 'mdn';
```

## 变体与关联

- **绝对路径直读**：若接口本身不做任何过滤，直接 `file=/etc/passwd` 或 `file=/var/www/html/config.php` 即可（库内已有 SeaCMS/下载接口类卡）。
- **编码/混杂分隔符绕过**：`%2e%2e/`、`....//`、混合斜杠等针对只做简单字符串匹配的过滤（库内已有对应卡）。
- **Java `Path.resolve` 绝对路径覆盖**：传入绝对路径时 `resolve` 直接替换基准路径（库内已有 Java 卡），与本卡 PHP 的“自拼 `..`+绝对目录”不同但同属绝对路径覆盖思路。
- **配置泄露后的利用**：数据库凭据可用于 phpMyAdmin 登录；若权限足够可 `into outfile` 或日志写 shell，权限不足则转向源码审计、上传/包含链。

## 检测与防御

- 文件下载使用固定白名单/ID 映射，不接受任意路径；必须用 `realpath()` 规范化最终路径后检查是否位于允许目录内（前缀匹配要加分隔符，防止 `/var/www/html2` 误判）。
- 不要用 `strstr($f,"../")` 这类输入黑名单；也不要依赖服务端自拼 `..` 的写法。
- 关闭 `@` 错误抑制以便发现异常；对下载接口做鉴权、限速与日志审计。
- 配置文件中数据库口令最小权限、定期轮换；Web 进程账户只读必要的站点文件。
- 监控大量不同 `f`/`file` 参数请求与对 `database.inc`、`config.inc.php`、`.bak` 等敏感文件的下载。

## 备注

- 原文为一次真实站点渗透叙事，download.php 源码在末尾贴出；绝对路径 payload 在作者环境成功（下载到 service.php、include.inc 与数据库配置），`/etc/passwd` 返回空白。该行为依赖 PHP 进程 cwd 与路径归一化，卡内 confidence 记 medium。
- 原文还提到用 `strings` 分析下载到的二进制文件得到大量目录/文件名，用于发现旁站；该步骤依赖具体文件内容，未作为独立技术点展开。
