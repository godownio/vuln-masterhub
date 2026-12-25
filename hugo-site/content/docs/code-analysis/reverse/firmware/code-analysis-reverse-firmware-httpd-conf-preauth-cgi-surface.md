---
id: code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface
title: 固件 httpd 攻击面枚举：netstat 定位监听服务后读 alias/rewrite 配置与统一鉴权分发器，圈出 pre-auth CGI 白名单
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: httpd-conf-rewrite-auth-dispatch-preauth-cgi-enumeration
tags:
- iot
- firmware
- httpd
- apache
- mod-rewrite
- cgi
- attack-surface
- pre-auth
- enumeration
cve: []
severity: info
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V946
  verified_at: '2026-11-18T02:54:48+08:00'
  notes: 已对照原文核对：netstat 枚举、alias.conf ScriptAlias、rewrite.conf RewriteCond/RewriteRule 及 cgi_api.php 统一鉴权分发推导 pre-auth 白名单(webpipe.cgi/login_mgr.cgi)与原文一致；配置片段逐字一致；方法论文卡无动态验证点，confidence high 属确定性配置推演。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface/
draft: false
kb_aliases:
- 固件 Web 攻击面枚举
- pre-auth CGI 定位
- RewriteRule cgi_api 分发器
- ScriptAlias 分析
- cgi_name 白名单
- IoT 固件漏洞挖掘第一步
---

## 一句话结论

拿到固件 rootfs 后，先用 `netstat -tulpn` 确认对外监听的服务，再对 Web 服务（httpd）的 `alias.conf` / `rewrite.conf` 逐条推演请求路由，并顺着"所有 `xx.cgi` 统一交给 `cgi_api.php?cgi_name=$1` 鉴权分发"的分发器逻辑找出无需登录即可通过的白名单 CGI，就能在逆向任何 CGI 二进制之前圈定认证前（pre-auth）可达的攻击面，把逆向精力集中在真正能从网络触达的入口上。

## 原理

- **先枚举服务面**：固件启动后哪些端口对外监听决定攻击面。`netstat -tulpn`（`-t` TCP、`-u` UDP、`-l` 仅监听、`-p` 显示进程）列出监听套接字；绑定 `0.0.0.0` / `::` 的端口网络可达（httpd:80/443、restsdk-server:8181、smbd:139/445、mysqld:3306、sshd:22 等），绑 `127.0.0.1` 的仅本机可访问。无法运行设备时可从 init 脚本 / 启动配置静态推断。
- **httpd 配置决定路由**：`find . -name "*.conf"` 枚举全部配置，优先读 `<服务>/conf/mods-enabled/alias.conf` 与 `rewrite.conf`（或 lighttpd 的 `url.rewrite*`、boa 的 `ScriptAlias`）：
  - `ScriptAlias /cgi-bin/ /var/www/cgi-bin/`：URL 前缀 `/cgi-bin/` 映射到磁盘 CGI 目录，`/cgi-bin/xx.cgi` 即执行该目录下的 CGI 程序。
  - `RewriteCond` 起过滤作用：如 `RewriteCond %{REMOTE_ADDR} !^127\.0\.0\.1$` 表示"请求不来自 localhost"时才应用下一条 `RewriteRule`。
  - `RewriteRule ^(\w*).cgi$ /web/cgi_api.php?cgi_name=$1&%{QUERY_STRING} [L]`：把所有 `xx.cgi` 请求统一重写到分发器 `cgi_api.php`，以 `cgi_name=xx` 传给后端；`[L]` 表示终止后续规则。
- **鉴权发生在分发器**：上述架构把"哪个 CGI 允许认证前访问"的决定权集中在 `cgi_api.php`（或等价二进制分发器）。未通过鉴权的 `xx.cgi` 到不了真实 CGI；能通过的 cgi 名单即 pre-auth 攻击面。示例固件中该白名单只有 `webpipe.cgi`（内部另有过鉴权）与 `login_mgr.cgi`。
- **为什么值得先做**：CGI 目录通常有几十个程序，盲目逆向成本高；先由配置和分发器逻辑推导可达性，可把"网络可达 + 无需登录"的入口缩到个位数，后续逆向（入口 `cgiMain` 按参数分发到功能函数）更有针对性。
- **注意 127.0.0.1 特例**：`RewriteCond ... !^127\.0\.0\.1$` 表明本机请求不受重写（通常供设备自身调用，不经过鉴权分发器）；若其他漏洞能伪造本机来源（SSRF/localhost 请求）可能绕过分发器，这是列枚举结果时值得标记的旁路。

## 触发条件

- 已取得固件 rootfs（binwalk 解包、从设备 dump 或 GPL 源码包），且 Web 配置以明文保存。
- 目标 Web 服务使用配置文件驱动的路由（Apache/lighttpd/boa/goahead 等），存在 CGI 或等价动态处理入口。
- 鉴权集中在一个分发器/中间层（PHP 脚本、Lua 或二进制），其逻辑可读或可反编译。
- 能在设备/仿真环境执行 `netstat`，或能从启动脚本还原监听配置。

## 利用步骤

1. **解包定位 Web 根**：binwalk 解固件，找到 httpd 安装目录、`conf/`、CGI 目录与 Web 根目录；确认 GPL 源码包是否随固件提供（对照源码可加速逆向）。
2. **枚举监听面**：设备或仿真环境 `netstat -tulpn`；标记绑定 `0.0.0.0`/`::` 的进程与端口，区分仅本机端口。
3. **读 httpd 配置**：`find . -name "*.conf"` 后逐个读 `alias.conf`、`rewrite.conf`（及 `sites-enabled/`、`ports.conf`），把 URL → 真实文件/分发器的映射画出来，标注每条 RewriteCond 的过滤条件。
4. **定位鉴权分发器**：从 RewriteRule 的目标（如 `/web/cgi_api.php?cgi_name=$1`）找到分发脚本/二进制；阅读其对 `cgi_name` 的校验逻辑，列出无需登录即可放行的 CGI 白名单。
5. **圈定 pre-auth 入口**：白名单内的每个 CGI 都是候选；记录其入口函数（通常 `cgiMain`，按 `cmd` 等参数分发到功能函数）与接受的参数。
6. **进入漏洞分析**：对白名单 CGI 逐个反编译/逆向参数处理路径（如登录、管道、配置类功能），优先看字符串拷贝、命令拼接、文件操作等 sink；需要动态验证时用 qemu 仿真起 httpd（见关联卡）。
7. **标记旁路**：记录 `!^127\.0\.0\.1$` 等本机豁免规则、内部调用接口，作为后续 SSRF/伪造来源绕过的候选。

## PoC

请求路由推演示例（固件配置）：

```apache
# alias.conf
ScriptAlias /cgi-bin/ /var/www/cgi-bin/

# rewrite.conf
<Directory "/var/www/cgi-bin/">
    RewriteCond %{REMOTE_ADDR} !^127\.0\.0\.1$
    RewriteCond $1 !^abFiles$
    RewriteRule ^(\w*).cgi$ /web/cgi_api.php?cgi_name=$1&%{QUERY_STRING} [L]
</Directory>

# XML 接口的同类重写
RewriteCond expr "%{REQUEST_URI} != '/xml/english.xml'"
RewriteRule ^/xml/(.*) /cgi-bin/webpipe.cgi
```

推演结论：外部访问 `/cgi-bin/xx.cgi` → 重写到 `/web/cgi_api.php?cgi_name=xx` → 分发器鉴权，仅 `webpipe.cgi`、`login_mgr.cgi` 在 pre-auth 白名单 → 这两个是优先逆向目标（其中 `login_mgr.cgi` 的 `cmd=wd_login` 分支为实际漏洞入口）。

正常请求样例（确认入口行为）：

```http
POST /cgi-bin/login_mgr.cgi HTTP/1.1
Host: TARGET
Content-Type: application/x-www-form-urlencoded

cmd=wd_login&username=admin&pwd=YWRtaW4%3D&port=
```

## 变体与关联

- **变体（其他 httpd）**：lighttpd 用 `url.rewrite-once` / `alias.url`；boa 用 `ScriptAlias`；goahead 用 `websFormDefine`/`websAspDefine` 注册表（直接读注册代码可枚举全部 URL → 处理函数映射）。原理相同：路由与鉴权层先于业务二进制。
- **变体（分发器形态）**：统一鉴权可能是 PHP 脚本、Lua（OpenWrt luci 的 `dispatcher.lua`）、或独立二进制（如 `restsdk-server`）；对二进制分发器用 `cgi_name` 字符串交叉引用定位校验分支。
- **关联**：[[iot-wd-pr4100-login-mgr-cgi-preauth-stack-overflow-rce]]（本方法定位到 `login_mgr.cgi` 并挖到 pre-auth 栈溢出 RCE 的完整案例）、[[code-analysis-reverse-firmware-arm32-qemu-user-chroot-patch-br0]] 与 [[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]]（仿真起 httpd 做动态验证）。
- **边界**：配置经过加密/混淆、鉴权分散在各 CGI 内部、或 httpd 为静态编译无配置文件可读时，本方法退化，需要直接逆向二进制路由表。

## 检测与防御

- **防守视角**：Web 管理面默认仅内网可访问，不直接暴露公网；鉴权分发器白名单按最小权限维护，新增 CGI 必须经过评审；本机豁免（`127.0.0.1`）接口需额外鉴权，防止 SSRF 借道。
- **检测**：审计固件更新是否引入新的 pre-auth 白名单 CGI；对设备上异常的 `/cgi-bin/*.cgi` 直接访问（未经 UI 的正常流程）与超长参数做告警。
