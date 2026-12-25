---
id: web-php-rce-fastcgi-extension-arbitrary-ext-php-n-server-antproxy
title: disable_functions 绕过完整链路：FastCGI PHP_ADMIN_VALUE extension 加载内嵌命令的任意扩展 → 起 php -n -S 无 php.ini 的内置服务器 → .antproxy.php 代理执行命令
type: scenario
domain: web
path: web/php/rce
technique: fastcgi-extension-arbitrary-ext-php-n-new-server-proxy
tags:
- php
- rce
- disable-functions
- fastcgi
- php-fpm
- extension
- arbitrary-extension
- antsword
- antproxy
- bypass
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1293
  verified_at: '2026-12-15T06:28:58+08:00'
  notes: 已对照原文及4张图核对：ss/ps 显示 127.0.0.1:60049 php -n -S(图01/02)；IDA 反编译 DllEntryPoint 为 system("[command ]") return 1(图03)；hex 视图 1544/1683 偏移与 [command ] 占位区(图04)；core/php_fpm/index.js 的 port 60000-65000、generateExt start/end patch、PHP_VALUE/PHP_ADMIN_VALUE extension、.antproxy.php curl 代理链路均与原文一致。原文提及的竞赛名未进入卡片正文/标题/别名。与既有 web-php-rce-fastcgi-php-admin-value-extension-so 等同 sink 但 payload 与完整链路(任意扩展+新起 php -n -S+代理马)不同，dedup 判 related 非同链。路径 web/php/rce 合法，domain=web；原文无受影响版本，未设 versions。
url: /docs/web/php/rce/web-php-rce-fastcgi-extension-arbitrary-ext-php-n-server-antproxy/
draft: false
kb_aliases:
- 蚁剑 PHP-FPM 模式 disable_functions 绕过
- 蚁剑 FastCGI disable_functions
- antproxy.php php -n -S
- 任意扩展内嵌命令
- 二进制 patch 扩展命令
- php -n -S 绕过 disable_functions
- arbitrary-php-extension
---

## 一句话结论

有 PHP 代码执行但 `disable_functions` 禁掉了命令函数、且能打 PHP-FPM 时，一条完整链路是：FastCGI 请求里用 `PHP_VALUE`/`PHP_ADMIN_VALUE` 的 `extension=<path>` 加载「任意扩展」（一个把命令嵌在二进制固定偏移里的 PHP 扩展，入口 `system("[command ]")`），扩展加载时执行命令 `php -n -S 127.0.0.1:<端口> -t <web根目录>` 起一个**不读 php.ini** 的新内置 PHP 服务器（`-n`，disable_functions 不在其中生效），再用投放到 Web 目录的 `.antproxy.php` 把外部请求代理给它——后续命令都在这个新 PHP 进程里以 Web 用户身份执行。

## 原理

- **disable_functions 只作用于读 php.ini 的那个 PHP 进程**：它是 PHP 启动时按配置从函数表移除函数的结果。`php -n` 表示不加载任何 php.ini，新起的 `-S` 内置服务器没有 disable_functions 限制，`system`/`exec` 等可直接用。所以思路不是"在当前进程里绕"，而是"另起一个没有这份配置的 PHP 进程，再把流量引过去"。
- **怎么在受限环境里起新进程**：当前 WebShell 进程的命令函数被禁，但 `dlopen` 扩展加载不受 disable_functions 管。PHP-FPM 的可配置项 `extension` 属 PHP_INI_SYSTEM 级，可通过 FastCGI 的 `PHP_ADMIN_VALUE`（部分环境 `PHP_VALUE` 亦可）传入；FPM 收到请求后按 `extension=/path/xx.so` 加载该共享库——扩展的入口点（`DllEntryPoint`/`zm_startup`/constructor）在 C 层执行，不经过 PHP 函数表，调用 `system()` 完成"起新 PHP 服务器"这一步。
- **任意扩展（内嵌命令的可变扩展）**：与其每个 PHP 小版本现编译一份恶意 so，不如用一个"指令占位符"二进制——扩展里预留一段被 `[` `]` 包住的空白命令区（如 `system("[command ]")`，余下用空格填充），加载前把命令字符串直接写进这段偏移（按文件的 start/end 偏移写）、`end` 处补 0，就得到"动态扩展"；扩展入口拿到命令并 `system()`，也即"从 `[` 开始到 `]` 里填命令"。作者用 IDA 反编译 DLL 验证：`DllEntryPoint` 即 `system("[command ]"); return 1;`，而十六进制里 `[command ]` 后紧跟 `system`、`MSVCRT.dll` 字样。
- **为什么要代理马 `.antproxy.php`**：新起的 `php -n -S` 只监听 `127.0.0.1:<端口>`（随机 60000~65000，如 60049），外部打不到；于是在 Web 根目录放 `.antproxy.php`，它用 `curl` 把 `QUERY_STRING` 原样转给 `http://127.0.0.1:60049/index.php?...`，shell 请求经它落到新 PHP 服务器上执行，形成"外部 → 代理马 → 本地新服务器"通道。
- **为什么扩展不能直接当马用**：PHP 在加载扩展时强校验 build 版本号（小版本必须一致），面向每个小版本都要单独编译/分发扩展、上传时还要判断版本，比较麻烦；因此真实实现用扩展只做一步"起新服务器"，真正的命令执行留给无 php.ini 的 `-S` 服务器。

## 触发条件

- 已能执行 PHP 代码（WebShell/文件包含等）但 `disable_functions` 禁用了命令函数。
- 能访问 PHP-FPM 的 Unix socket 或 TCP 端口（发伪造 FastCGI 请求）。
- 能上传/写入一个与目标 PHP 版本（小版本）匹配的扩展文件（任意扩展二进制）。
- `extension` 可通过 FastCGI 的 `PHP_ADMIN_VALUE`/`PHP_VALUE` 设置，且 FPM 对扩展路径可读。
- Web 目录可写（投放 `.antproxy.php`），且本地 new server 端口无占用。

## 利用步骤

1. 确认 `disable_functions` 禁用命令函数；拿到 phpinfo（PHP 版本、`extension_dir`、FPM socket 路径、web 根）。
2. 准备任意扩展：按目标 PHP 版本取一份内嵌命令占位符的扩展二进制；按源码中的 start/end 偏移，把 `php -n -S 127.0.0.1:<port> -t <docroot>` 写进命令区（`end` 处置 0，其余空白填充）。
3. 用 FastCGI 客户端构造请求，设置 `PHP_VALUE` 与 `PHP_ADMIN_VALUE` 为 `extension=<扩展路径>`，`SCRIPT_FILENAME` 指向站点某个已存在的 php 文件；FPM 加载扩展 → 入口 `system(cmd)` → 起新内置 PHP 服务器。
4. 在 Web 可写目录写入 `.antproxy.php`（把 `QUERY_STRING` 转发至 `http://127.0.0.1:<port>/index.php?...`）。
5. 之后通过 `.antproxy.php` 发 shell 请求，落到新 `php -n -S` 服务器执行——`system` 等可用，命令以 Web 用户身份执行。
6. 验证：目标机上 `ps aux | grep <port>` 可见 `php -n -S 127.0.0.1:<port> -t <docroot>`。

## PoC

```php
// .antproxy.php（代理马，放到 Web 目录）
<?php
set_time_limit(120);
$a = curl_init();
curl_setopt($a, CURLOPT_URL, "http://127.0.0.1:60049/index.php?".$_SERVER['QUERY_STRING']);
// ... 输出并关闭
```

```
# 任意扩展补丁（示意，偏移依扩展文件而定）
# 以 ant_x86.dll 为例：start=1544, end=1683（长度 139 字节）
# 把 "[command ]" 区域的占位空格写成命令，end 处写 0：
cmd = "php -n -S 127.0.0.1:60049 -t /var/www/html"
fileBuff[end] = 0
fileBuff.write(b' ' * (end - start), start)
fileBuff.write(cmd, start)

# FastCGI 请求（PHP-FPM）中加：
PHP_VALUE       = extension=/tmp/ant_x86.dll
PHP_ADMIN_VALUE = extension=/tmp/ant_x86.dll
```

```
# 扩展入口（IDA 反编译）
BOOL __stdcall DllEntryPoint(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    system("[command ]");
    return 1;
}
```

## 变体与关联

- **通用加载机制**：同一 FastCGI `PHP_ADMIN_VALUE extension=` 通道也用于直接加载带 constructor 的 .so（见相关卡），本卡的差异是加载的是"内嵌命令的任意扩展"（免编译、二进制内 patch 命令）并接一段 `php -n -S` + 代理马。
- **LD_PRELOAD 变体**：蚁剑的 LD_PRELOAD 插件——上传 .so 与 `.antproxy.php`，新起 PHP WebServer 加载 so 并代理（见关联卡），同样"新起服务 + 代理马"，但新服务由插件启动、靠 LD_PRELOAD 注入。
- **任意扩展实现参考**：arbitrary-php-extension（占位符 patch 思路）；扩展可直接在入口跑命令，因此也可不发新服务器而直接命令执行（代价是扩展必须与 PHP 小版本严格匹配，需多版本编译分发）。
- 与此前"改 ini 配置绕过"、"传 PHP_ADMIN_VALUE 引入 so 库"的公开思路同源（PHP-FPM ini 注入一侧）。

## 检测与防御

- `disable_functions` 之外：把 FPM socket 权限收紧（仅 Web 用户可访问）、限制 FastCGI 头（禁用 `PHP_VALUE`/`PHP_ADMIN_VALUE`，如 nginx 设 `fastcgi_param` 白名单/清空）。
- 监控 Web 目录新增的 `.antproxy.php` 等隐藏文件、HTTP 访问异常（隐藏点文件、127.0.0.1 内部请求）。
- 监控进程：异常 `php -n -S` / `-S 127.0.0.1:*` 新进程；`extension=` 指向非标准目录的动态加载（auditd/EDR）。
- 限制 Web 用户可写回调/上传目录的 PHP 执行与二进制落地；对 `php_value` `extension` 关键字做 WAF/审计告警。
