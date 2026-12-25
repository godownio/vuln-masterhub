---
id: web-generic-command-injection-find-symlink-webroot-file-read
title: 命令注入后 ls 与文件名被过滤的读取路径：find / -print 枚举全盘，再用 ln -s / <webroot>/aaa 把根目录挂进 Web 根，以静态文件方式绕过注入参数关键字过滤
type: scenario
domain: web
path: web/generic
technique: command-injection-find-symlink-webroot-read
tags:
- web
- command-injection
- linux
- symlink
- waf-bypass
- file-read
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1152
  verified_at: '2026-12-13T12:09:40+08:00'
  notes: 已对照原文核对：ls被过滤后用 find / -print 枚举、文件名含过滤词时用 ln -s / /var/www/html/aaa 挂根目录并以静态路径读取的步骤与原文文字一致；注明原文图片01与02重复、该步骤无独立截图佐证，卡片 confidence 为 medium 合理。
url: /docs/web/generic/web-generic-command-injection-find-symlink-webroot-file-read/
draft: false
kb_aliases:
- find / -print 列目录
- ls 被过滤用 find
- ln -s / 软链接根目录
- 软链接挂根目录到 web 根
- 文件名被过滤绕过
- WAF 参数过滤绕过读文件
- 静态文件方式读 flag
---

## 一句话结论

在 Linux 命令注入点可执行但 `ls` 被过滤、目标文件名又含 WAF 关键字（如 flag）而无法拼进注入参数时，先用 `find / -print` 枚举全盘文件名；再用 `ln -s / /var/www/html/aaa` 把根目录软链接到 Web 根目录，浏览器直接请求 `/aaa/<路径>` 让 Web 服务器以静态文件方式读出内容——注入参数里不出现被过滤的文件名，关键字过滤因此失效。

## 原理

- **`find` 是 `ls` 的替代枚举器**：过滤规则针对命令关键字时，`find / -print`（或 `find / -name "*"`）不依赖 `ls`，同样能递归列出目录与文件名；输出可直接回显，也可写文件/外带。
- **过滤的是"注入参数"，不是"HTTP 静态文件路径"**：目标文件名带 `flag` 等黑名单词时，把它放进 `cmd=cat flag_xxx` 会被 WAF 拦截；但软链接建立后，读取动作变成对 `/aaa/flag_xxx` 的普通 GET——该 URL 不经过注入参数的黑名单逻辑（或只受静态资源规则约束），内容由 Web 服务器直接返回。命令注入只用来建立软链接，不再承载敏感文件名。
- **软链接由文件系统解析**：`ln -s / /var/www/html/aaa` 创建的 `aaa` 是指向 `/` 的符号链接；Web 服务器把 `/aaa/xxx` 解析为文件系统路径 `/xxx` 并读取。只要 Web 进程对目标文件有读权限、Web 根目录对该进程可写（能创建链接），即可读取任意路径。
- **为什么写 Web 根可行**：Web 应用通常以 www-data/apache 等身份运行，对站点目录有写权限（上传、缓存、模板）；在可执行命令的第一视角下，写一个软链接比上传 webshell 更隐蔽，也不需要解析器。
- **边界**：目标 Web 服务器若禁止跟随符号链接（如 Nginx `disable_symlinks`、Apache `Options -FollowSymLinks`）或对静态路径做 realpath 越界校验，则失效；Web 根不可写、`ln` 被过滤、`open_basedir` 限制读取范围时也需另找路径（写文件到 Web 根、`find -exec cp` 等）。

## 触发条件

- 存在命令注入/任意命令执行（Webshell、RCE），命令关键字过滤包含 `ls` 或目标文件名中的词。
- Linux 目标，Web 进程对站点目录（或某个可通过 URL 访问的目录）有写权限。
- Web 服务器允许跟随符号链接且未对静态路径做越界校验。
- 目标文件对 Web 进程可读（root 私有文件需提权或换路径）。

## 利用步骤

1. 确认注入可用：用不含被过滤词的命令验证回显（如 `id`、`echo`），必要时用变量拼接、编码、`$IFS` 等绕过空格/符号过滤。
2. `ls` 被过滤时枚举文件：`find / -print`（信息量大时可加 `-name "*flag*"`、`-maxdepth` 缩小范围）；若回显受限，把输出重定向到 Web 根下可访问文件或通过 DNS/HTTP 外带。
3. 锁定目标文件路径（如 `/flag_8dGVrMvI`）。若文件名含黑名单词，不要尝试把它拼进注入参数。
4. 建立软链接：`ln -s / /var/www/html/aaa`（Web 根按实际路径替换；也可只链接目标目录 `/etc`、`/root`，减少暴露面）。
5. 直接访问 `http://target/aaa/flag_8dGVrMvI`，由静态文件服务返回内容；目录可访问时可直接浏览 `http://target/aaa/`。
6. 读取后清理：`rm /var/www/html/aaa`，避免留下后门路径被防守方发现。

## PoC

```text
# 1) ls 被过滤时的枚举
find / -print
find / -name "*flag*" -maxdepth 3

# 2) 把根目录软链接进 Web 根（路径按站点实际调整）
ln -s / /var/www/html/aaa

# 3) 以静态文件方式读取（注入参数中不再出现被过滤的文件名）
GET /aaa/flag_8dGVrMvI HTTP/1.1

# 4) 清理
rm /var/www/html/aaa
```

```text
# 盲注入/回显受限时的替代：枚举结果写入可访问文件
find / -name "*flag*" -maxdepth 3 > /var/www/html/aaa.txt
GET /aaa.txt
```

## 变体与关联

- **不建链接直接复制**：`find / -name "*flag*" -exec cp {} /var/www/html/x.txt \;`，用 `find -exec` 绕过 `cp` 关键字或参数过滤。
- **软链接目标**：`/`、`/root`、`/home`、`/etc`；也可链接单个文件 `ln -s /flag /var/www/html/f`。
- **Web 根不可写**：上传目录/缓存目录通常可写且可访问，把链接建在那里；或利用应用自身的文件写入功能。
- **同类"绕过参数黑名单读文件"思路**：命令中不出现敏感词，改用通配符（`cat /f*`）、变量拼接、软链接、编码等方式，参见 [[web-generic-command-injection-longtask-name-blacklist-ifs-decimal-ip-wget-pipe]] 等黑名单绕过卡。
- **关联**：已获得命令执行后的文件外带技巧（DNS/HTTP）见 [[ctf-web-noecho-ping-base64-dns-exfil]]；符号链接读取类漏洞（压缩包/导入包内软链接）见 [[web-generic-file-upload-archive-symlink-extract-read-write]]。

## 检测与防御

- **检测**：Web 进程执行 `ln`/`find` 等非业务命令；站点目录出现指向 `/`、`/root` 等敏感目录的符号链接（文件完整性监控、`find -type l` 定期扫描）；对 `aaa/<敏感文件名>` 的异常静态请求。
- **Web 服务器**：Nginx `disable_symlinks on`、Apache 关闭 `FollowSymLinks` 或使用 `Options -FollowSymLinks`；静态文件服务做 realpath 校验，禁止越出站点根。
- **应用侧**：消除命令注入（参数化、禁用危险函数）；Web 根目录对运行账号只读（上传目录单独隔离）；`open_basedir` 限制 PHP 可访问路径；最小权限运行。
- **响应**：发现可疑软链接立即删除并排查同期命令执行日志、Web 访问日志与文件时间线，确认是否有其他落地文件/webshell。
