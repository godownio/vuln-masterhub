---
id: web-php-file-inclusion-phpcms961-down-ak-arbitrary-file-read-bypass
title: PHPCMS v9.6.1 前台任意文件读取：down.php 的 a_k sys_auth 链路 + 后缀正则被 <> 替换绕过（ph>p），9.6.2 Windows %81 仍可绕
type: scenario
domain: web
path: web/php/file-inclusion
technique: phpcms961-down-ak-sys-auth-arbitrary-file-read-bypass
affected_versions: PHPCMS v9.6.1；PHPCMS v9.6.2（Windows 下 %81 绕过）
tags:
- php
- phpcms
- arbitrary-file-read
- file-download
- sys_auth
- blacklist-bypass
- urlencode
- windows
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1294
  verified_at: '2026-12-15T06:46:53+08:00'
  notes: '已对照原文及14张图（含07拆分图）核对：down.php download() 的 pc_auth_key=md5(auth_key+UA+''down'')、两次 preg_match 后缀黑名单在 str_replace(array(''<'',''>'')) 之前、init() 回显 a_k 于 download 模板、图06 Burp 响应 Content-Type: ph>p 读出 database 配置、v9.6.1→9.6.2 diff 把正则下移、图09 Windows %81 demo，均与卡片一致。affected_versions 按原文明示保持。未实际复现。'
url: /docs/web/php/file-inclusion/web-php-file-inclusion-phpcms961-down-ak-arbitrary-file-read-bypass/
draft: false
kb_aliases:
- PHPCMS 9.6.1 任意文件读取
- phpcms down.php 任意文件下载
- a_k sys_auth 文件读取
- ph>p 后缀绕过
- PHPCMS 9.6.2 任意文件下载 Windows 绕过
- pc_auth_key md5 auth_key UA down
---

## 一句话结论

PHPCMS v9.6.1 的 `content/down.php` 下载功能把 `a_k` 用 `md5(auth_key . User-Agent . 'down')` 派生的 `$pc_auth_key` 解密、`parse_str` 出文件路径 `$f`，最后 `file_down()` 直接 `readfile()`；其「后缀黑名单正则 `/(php|phtml|...)(\.|$)/i`」在 `str_replace(array('<','>'), '', $fileurl)` 之前执行，因此把后缀写成 `ph>p`、把 `..` 用 `>`/`<` 拆开（`>` 因 `safe_replace` 需二次 URL 编码 `%25253e`），去 `<>` 后即恢复 `.php`/`../` 绕过黑名单读任意文件；`a_k` 本身由同一文件 `init()` 把攻击者给的 `$f` 等用 `$pc_auth_key` 加密后回显在页面链接给出（首段加密串经前作 SQL 注入的四步攻击链获得）。v9.6.2 把正则挪到 `file_down` 前，但 Windows 下 `.php` 后追加 `%81` 字节仍可绕过，网传的 9.6.2 任意文件下载。

## 原理

- **download()**（`phpcms/modules/content/down.php`）：`$a_k = trim($_GET['a_k'])` → `$pc_auth_key = md5(pc_base::load_config('system','auth_key').$_SERVER['HTTP_USER_AGENT'].'down')` → `$a_k = sys_auth($a_k, 'DECODE', $pc_auth_key)` → `safe_replace($a_k)` → `parse_str($a_k)` 得到 `$i,$m,$f,$s,$t,$ip,$modelid`；校验 `$t`（10 位时间戳、与 SYS_TIME 差 ≤3600）、`$ip`（点分 IP）等；两次 `preg_match('/(php|phtml|php3|php4|jsp|dll|asp|cer|asa|shtml|shtm|aspx|asax|cgi|fcgi|pl)(\.|$)/i', ...)`（对 `$f` 和 `$fileurl`）；远程 URL（`http://`/`ftp://`）走 header Location；本地则 `$fileurl = str_replace(array('<','>'), '', $fileurl)` 后 `file_down($fileurl, $filename)`，结尾 `readfile($filepath)`（图 01）。
- **黑名单绕过**：正则与 `strpos($f,'..')`/`strpos($f,':\\')` 检测都发生在 `str_replace(array('<','>'),'',$fileurl)` 之前 → 后缀写 `ph>p`（或 `ph<p`），去 `<>` 后恢复 `php`；`..` 同理用 `<>` 拆开（原文举例 `.>..` 形态）；而链中间还有 `safe_replace` + 两次 `parse_str`，`>` 会被 safe_replace 转义/处理，原文提示 `>` 需二次 URL 编码为 `%25253e` 才走得通。
- **a_k 的来源**：同一文件 `init()` 取 `a_k` → `sys_auth($a_k,'DECODE',pc_base::load_config('system','auth_key'))`（注意首段用裸 auth_key，不含 UA/'down'）→ `safe_replace` → `parse_str`；仅 `$i=intval($i)`、`$modelid/$catid` intval，`$f` 原样；随后 `$pc_auth_key = md5(auth_key . $_SERVER['HTTP_USER_AGENT'] . 'down')`，`$a_k = urlencode(sys_auth("i=$i&d=$d&s=$s&t=".SYS_TIME."&ip=".ip()."&m=$m&f=$f&modelid=".$modelid, 'ENCODE', $pc_auth_key))`，`$downurl = '?m=content&c=down&a=download&a_k='.$a_k`，`include_template('content','download')`——模板 `content/download.php` 里 `<a href="<?php echo $downurl?>">` 把 `a_k` 回显，攻击者拿回来调 download（图 03/04）。
- **首段 a_k（auth_key 加密串）如何拿**：原文「与上篇 SQL 注入攻击链前两步相同」（图 07 四步）——#1 `wap/index.php::__construct`：`param::set_cookie('siteid', $_GET['siteid'])` 设 siteid cookie；#2 `attachment/attachments.php::__construct`：`sys_auth($_POST['userid_flash'],'DECODE')` 非空即绕过登录检测，`swfupload_json()` 把 `$_GET['src']`（safe_replace）等 json_encode 写入 `att_json` cookie；#3 down.php `init()` 解密 payload、parse_str 变量覆盖并从页面取新加密 payload；#4 download() 解密新 payload 读文件。
- **v9.6.2 修复**：把后缀正则挪到 `str_replace(array('<','>'),'',$fileurl)` 之后、紧贴 `file_down`（图 08 diff：7 处差异），`ph>p` 失效；但 Windows 上 `readfile('index.php'.urldecode('%81'))` 仍能读出 `index.php` 源码（图 09 的 demo.php/view-source 演示），即 `.php` 后追加 0x81 字节可越过 `(php|...)(\.|$)` 正则——网传的 PHPCMS v9.6.2 任意文件下载。
- **为什么高价值**：能读 `caches/configs/system.php`（auth_key、数据库账号密码，图 06/12），也是本系列下一张「9.6.2 前台 SQL 注入」的前置取密钥步骤。

## 触发条件

- 目标为 PHPCMS v9.6.1（任意文件读取），或 v9.6.2 且运行在 Windows（%81 绕过）。
- 前台可访问 `index.php?m=content&c=down&a=init` 与 `a=download`。
- 能按前两步攻击链把可控数据喂给 `init()`/`download()` 的加密参数（攻击链依赖 wap/index.php 与 attachment 模块控制器）；或已从任意文件读取拿到 auth_key 可直接构造 a_k。
- Web 进程有权限读目标文件（configs/system.php 等）。

## 利用步骤

1. 按图 07 前两步：`index.php` 设/用 siteid cookie（`param::set_cookie('siteid', $_GET['siteid'])`）；向 attachment 模块提交 `userid_flash`（能 sys_auth 解密为非空即绕过 `please_login`），调 `swfupload_json` 把 `src` 等写入 `att_json` cookie。
2. 第 3 步：访问 `down.php init()`，`a_k` 解密出 `$i,$m,$f...` 后，服务端用 `$pc_auth_key` 重新加密并 `$downurl` 输出到 `content/download.php` 模板的链接里。
3. 从页面链接取 `a_k`；构造 `f` 的值：后缀 `.ph>p`（去 `<>` 后 `.php`）、`..` 用 `<`/`>` 拆开、`>` 二次编码 `%25253e`。
4. 请求 `a=download&a_k=<拿到的a_k>`：`download()` 解密 → 过黑名单（`ph>p` 不匹配 `(php)(\.|$)`）→ `str_replace` 去掉 `<>` → `file_down($fileurl,$filename)` → `readfile()`。
5. 读 `caches/configs/system.php` 等（原文 Burp 示例响应 `Content-Type: ph>p`，返回 database 配置 hostname/username=root/password=toor 等）。
6. v9.6.2（Windows）：在 `.php` 后追加 `%81` 字节绕过补丁正则（demo `readfile('index.php'.urldecode('%81'))`）。

## PoC

```text
# 攻击链四步（图 07 原文总结）
# 1) wap/index.php __construct: param::set_cookie('siteid', $_GET['siteid'])
# 2) attachment attachments.php __construct: sys_auth($_POST['userid_flash'],'DECODE') 非空绕过登录
#    swfupload_json(): $arr['src']=safe_replace(trim($_GET['src'])); param::set_cookie('att_json', json_encode($arr))
# 3) down.php init(): sys_auth DECODE(auth_key) → safe_replace → parse_str → $f 可控 →
#    $a_k = urlencode(sys_auth("i=$i&d=$d&s=$s&t=".SYS_TIME."&ip=".ip()."&m=$m&f=$f&modelid=".$modelid,'ENCODE',$pc_auth_key))
#    $downurl = '?m=content&c=down&a=download&a_k='.$a_k; include_template('content','download')  → 页面回显 a_k
# 4) down.php download(): sys_auth DECODE($pc_auth_key) → safe_replace → parse_str →
#    preg_match 检查（str_replace 之前）→ str_replace(array('<','>'),'',$fileurl) → file_down() → readfile()

$pc_auth_key = md5(pc_base::load_config('system','auth_key').$_SERVER['HTTP_USER_AGENT'].'down');

# 后缀/路径绕过： .ph>p  → 去 <> 后 .php ； .. 用 <> 拆开； > 二次编码 %25253e
# 9.6.2 Windows 绕过： readfile('index.php' . urldecode('%81'))
```

说明：原文只给关键代码截图与四步流程图，未给完整可复制的 a_k payload（图 06 的密文不复刻）；以上为要点整理。

## 变体与关联

- 同 CMS 下一洞（依赖本卡读取 auth_key）：[[web-generic-sqli-phpcms962-member-auth-cookie-sqli]]。
- 文件下载/读取类绕过对照：[[web-php-file-inclusion-base64-path-param-urlencode-suffix-bypass]]、[[web-php-file-inclusion-file-wrapper-local-read]]。
- 补丁绕过思路（Windows 文件名尾随字节）：9.6.2 之后仍有 %81 绕过，说明「正则黑名单 + 换位置」不等于修复。
- 边界：9.6.1 可用；9.6.2 非 Windows 平台不成立；无 auth_key/加密串构造条件时该链不发起。

## 检测与防御

- 检测：`m=content&c=down&a=download` 的 `a_k` 含超长 base64/密文；`f`/`fileurl` 含 `>`、`<`、`%25253e`、`%81` 等异常编码；读取 `caches/configs/system.php` 等非下载业务文件；attachment `swfupload_json` 异常调用（`userid_flash` 乱填、src 含 payload）。
- 防御：升级并打上 9.6.2 之后的修复；下载接口白名单化（固定目录、后缀白名单、realpath 校验在 webroot 内）；`system.php` 不可被读、数据库最小权限；WAF 拦截 `a_k`/`f` 中 `<>` 与二次编码。
- 修复：把后缀检查与路径规范化（realpath）放到真正 `readfile` 前，拒绝 `<>`/null/特殊后缀；不要用可逆加密（sys_auth）传递可控文件路径。
