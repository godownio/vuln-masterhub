---
id: ctf-web-apache-hidden-module-referer-base64-popen-backdoor
title: Apache 隐藏模块后门：info.php 的 Loaded Modules 暴露非标准模块，下载 .so 逆向出 Referer 头 Base64 解码后 popen 的命令通道
type: scenario
domain: ctf
path: ctf/web
technique: apache-hidden-module-referer-base64-popen-backdoor
tags:
- apache
- backdoor
- module
- referer
- base64
- popen
- reverse
- phpinfo
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1284
  verified_at: '2026-12-15T03:52:23+08:00'
  notes: 已对照原文与图 29-35 核对：info.php Loaded Modules 暴露 mod_cocktail、.so 逆向 Referer 遍历（24 步长）+ j_remix Base64 解码 + popen/ap_rwrite、download.php 读 config.php 与 mysql 查库均一致；domain=ctf 与 path ctf/web 一致；无 sources 字段；未实机复现。
url: /docs/ctf/web/ctf-web-apache-hidden-module-referer-base64-popen-backdoor/
draft: false
kb_aliases:
- mod_cocktail
- Apache 隐藏模块后门
- Referer popen 后门
- Loaded Modules 非标准模块
- 模块自定义 base64 命令通道
---

## 一句话结论

当站点的 Apache 被植入了非标准模块（原文为 `mod_cocktail`）时，`phpinfo()`/`info.php` 的 Loaded Modules 会把它列出来；拿到 `mod_cocktail.so` 逆向可见模块遍历请求头找 `Referer`，把其值交给 `j_remix`（标准 Base64 解码）后 `popen(解码结果, "r")` 执行，并用 `fread`+`ap_rwrite` 把 stdout 原样写回响应——于是任意请求只要带 `Referer: base64(命令)` 就能在服务器上执行命令并直接拿到回显；配合站内任意文件下载泄露的 MySQL 凭据，可用该通道跑 `mysql` 客户端查库取 flag。

## 原理

- **从哪里发现**：`info.php`（`phpinfo()`）的 Loaded Modules / Apache 模块列表里出现非标准模块名（原文选中 `mod_cocktail` 高亮，明显与 core/prefork 等自带模块不同）。
- **逆向模块**：模块 handler 遍历请求头表（apr_table 结构，按 `24*步长` 取条目，`memcmp(..., "Referer", 7)` 匹配头名），命中后取该条目的值指针（条目内偏移 8 处）传给 `j_remix()` 解码到缓冲区；随后 `popen(buff, "r")`，循环 `fread(buf,1,0x100,fp)` 并用 `ap_rwrite(buf, n, request)` 写到响应体，`pclose` 收尾。
- **j_remix 是什么**：虽然名字叫 remix，实现是标准 Base64 解码——字母表 `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`，每 4 字符拼 3 字节、处理 `=` 填充。
- **为什么成立**：这不是“注入”，而是模块本身把 Referer 当命令通道（后门行为）：请求到达该模块的处理阶段就会无条件解码并 `popen`，命令输出直接进响应，无需认证、无需找注入点。
- **配套信息链**：站内还有 `download.php?filename=...` 形式的任意文件读取（原文用它读 `config.php` 得到 `$db_username="dba"` / `$db_password` 等），攻击者拿到数据库凭据后，通过该命令通道执行 `mysql -u<user> -p<pass> -e "show databases"` 这类命令查库（`use flag; show tables; select * from flag.flag`）。

## 触发条件

- Apache 加载了该隐藏/后门模块（`.so` 在 modules 目录、配置里有 LoadModule；
  `phpinfo()` 的 Loaded Modules 可列出）。
- Web 暴露了 `phpinfo()` 页面（或 `server-info` 等可列出模块的信息源）。
- 存在能看到/下载 `.so` 的途径（站内任意文件下载、目录列举、源码泄露等）。
- 攻击者能对任意路径发请求并控制 `Referer` 头（浏览器/脚本均可）。

## 利用步骤

1. 浏览 `info.php`（phpinfo）→ Loaded Modules 里找出非标准模块（原文 `mod_cocktail`）。
2. 通过站内下载（如 `download.php?filename=...`）取回 `mod_cocktail.so`（可取 `Makefile`、`mod_cocktail.la/.lo/.slo` 等同目录文件佐证）。
3. IDA 反编译：找 `Referer` 字符串引用 → 对应 handler → `j_remix` → `popen` → `fread`/`ap_rwrite`。
4. 识别 `j_remix` 为 Base64 解码（字母表、`=` 填充逻辑与标准实现一致）。
5. 发请求：`Referer: base64(cmd)`，响应体即命令输出。
6. 如 `download.php` 能读 `config.php`，拿到 DB 账号密码后用命令通道执行 `mysql -u... -p... -e "show databases;..."`，逐级查库表取 flag。

## PoC

```python
import base64, requests

cmd = b"id"
r = requests.get("http://target/", headers={"Referer": base64.b64encode(cmd).decode()})
print(r.text)   # 命令 stdout 原样回显
```

原文中 Referer 形如 `bXlzcWwgLXVkYmE...`（base64 解出是 `mysql -udba -p... -e "..."` 命令）。

## 变体与关联

- 另一类 Apache 配置级后门（mod_lua hook 隐藏路由）见 [[pentest-persistence-apache-mod-lua-hook-hidden-command-backdoor]]。
- 任意文件下载读配置泄露凭据属常见前置：[[web-php-bluecms-user-face-pic3-lit-pic-arbitrary-file-delete]] 等同类下载点逻辑可参考。
- 若模块取的是其它头（User-Agent/X-Forwarded-For），同理逆向后替换。

## 检测与防御

- 检测：`httpd -M` / `phpinfo` 模块列表与 `modules/` 目录哈希比对，发现非标准模块；`mod_*.so` 无对应源码/安装记录；access log 中出现异常长/Base64 形态 `Referer`；进程树出现 Apache 子进程 fork 出 `sh -c`/`mysql` 等。
- 防御：禁用 `phpinfo()` 暴露；对 Apache modules 目录做文件完整性监控；下载接口做白名单；审计所有非发行版自带模块并及时移除；启用 `mod_security` 类规则拦异常 Referer。
