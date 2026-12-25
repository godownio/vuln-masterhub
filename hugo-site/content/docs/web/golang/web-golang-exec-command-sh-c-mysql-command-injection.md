---
id: web-golang-exec-command-sh-c-mysql-command-injection
title: Go Web 借 sh -c 调 mysql CLI 的命令注入：搜索参数与 adminSID Cookie 拼进 SQL 双引号，闭合单引号后执行系统命令
type: scenario
domain: web
path: web/golang
technique: go-exec-command-sh-c-mysql-injection
tags:
- golang
- command-injection
- exec-command
- mysql-cli
- cookie
- sql-injection
- web
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1216
  verified_at: '2026-12-14T05:15:59+08:00'
  notes: 已对照原文及全部5张图片核对；搜索参数与 adminSID Cookie 两处 exec.Command sh -c mysql 拼接与原文一致；文章仅演示时间盲注，命令注入按源码拼接推断，confidence 保持 medium
url: /docs/web/golang/web-golang-exec-command-sh-c-mysql-command-injection/
draft: false
kb_aliases:
- Go 命令注入
- exec.Command sh -c 注入
- mysql CLI 拼接注入
- adminSID Cookie 命令注入
- Go Web 搜索注入
---

# 一句话结论

Go Web 应用为省事用 `exec.Command("sh","-c", "mysql -h ... -e 'select ... \" + userInput + \"'")` 调用 mysql 命令行时，用户输入被同时拼进 shell 单引号与 SQL 双引号：搜索表单参数可做基于时间的 SQL 注入（已演示），而任一入口（搜索参数、adminSID Cookie）只要带入单引号 `'` 就能闭合 shell 单引号，把 `;`、`$(...)`、反引号等命令注入到 `sh -c`，直接以 Web 进程权限执行系统命令。

# 原理

- **双重解释层**：`exec.Command("sh","-c", cmdString)` 把整条字符串交给 shell 再解释一次；字符串里既有 shell 的单引号包裹，又有 SQL 的双引号。用户输入被直接 `+` 拼接，未经过任何转义。
- **搜索入口（已演示 SQLi）**：`testStr := "mysql ... -e 'select ... where post like \"%" + searchWord + "%\"'"`，searchWord 位于 SQL 双引号内、shell 单引号内。payload `123%" and if(sleep(5),1,1)#` 改变 SQL 逻辑触发延时，证明拼接可控；由于输入同时处于 shell 单引号内，带入 `'` 即可结束 shell 字符串，再用 `;`/`$()`/反引号执行命令。
- **adminSID Cookie 入口（直接命令注入）**：`commandLine := "mysql ... -e 'select adminsid from ... where adminsessionid=\"" + adminSessionCookie + "\";'"`，Cookie 值同样拼接进 shell 单引号；提交 `adminSID=x'; id; #` 之类的值即可跳出 SQL/Shell 上下文执行命令。
- **为什么用占位符的 SQL 没注入**：同一应用大部分查询使用 `db.QueryRow("... where mail=?", mail)`，驱动会把参数转义（类似 addslashes），所以注入点集中在"字符串直接拼接 + 交给 shell"的位置；审计时应全局搜索 `exec.Command`、`sh -c`、`+ r.FormValue` 的组合。
- **利用条件**：输入能到达拼接点（搜索功能可能无需登录；adminSID 在 Cookie 中可任意设置）；`sh`/`mysql` 客户端存在于目标；Web 进程有执行权限。

# 触发条件

- Go Web 应用使用 `exec.Command("sh", "-c", ...)` 或 `os/exec` 拼接外部命令，且参数来自 `r.FormValue`、Cookie、Header 等用户可控输入。
- 输入未做 shell 转义/白名单，且处在引号包裹的 SQL/命令行字符串中。
- 目标容器/主机存在 `sh` 与对应 CLI（示例为 mysql 客户端），Web 进程可执行命令。
- 搜索类入口不要求登录，或攻击者能设置任意 Cookie。

# 利用步骤

1. 源码/黑盒定位拼接 sink：搜索 `exec.Command`、`sh -c`、`mysql -e`、`+ r.FormValue`、`+ cookie` 等组合。
2. 确认输入落点：表单搜索参数（POST `post`）或 Cookie（如 `adminSID`）。
3. 先做 SQL 注入验证（已演示手法）：`123%" and if(sleep(5),1,1)#`，观察响应延迟。
4. 命令注入验证：在参数中带入单引号闭合 shell 单引号，例如 `'; id; #`、`'; sleep 5; #`，用时间延迟或无回显外带确认；有回显时 `$(id)`、反引号亦可。
5. 成功后按授权范围执行只读命令验证权限，必要时反弹 shell（注意目标是否出网）。
6. 清理测试产生的数据/文件。

# PoC

```http
POST /timeline/search HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

post=123%" and if(sleep(5),1,1)#        # 已演示：时间盲注
```

```http
GET /admin/index HTTP/1.1
Host: target
Cookie: adminSID=x'; id; #
# 拼接后：mysql ... -e 'select ... where adminsessionid="x'; id; #";'
# 单引号闭合 shell 字符串，id 以 Web 进程权限执行
```

# 变体与关联

- Go 命令注入的其他形态：`web-golang-1panel-firewall-ip-command-injection-cve-2023-37477`（firewall-cmd 单引号拼接）、`web-golang-multipart-filename-javac-shell-command-injection`（上传文件名进 shell）、`web-golang-gin-middleware-missing-abort-authz-bypass-rce`（鉴权失败未 Abort 导致命令拼接接口可达）。
- 同类"调 CLI 而非驱动"的审计信号：`mysql -e`、`mysqldump`、`ffmpeg`、`tar`、`convert` 等外部命令 + 用户输入拼接。
- 变体：无回显时用 `sleep`/`curl DNSLog` 外带；若 shell 单引号被过滤，可尝试 `$'...'`、反引号或换行。

# 检测与防御

- 防御：不要用 shell 调 mysql 客户端，改用数据库驱动与参数化查询；必须调外部命令时使用参数数组形式（`exec.Command("mysql", "-e", sql, ...)`，不经 `sh -c`），对输入做严格白名单，Cookie/Header 同样视为不可信。
- 检测：进程树中出现 Web 服务派生 `sh -c mysql ...` 且命令行含引号/分号/`$(`；搜索接口出现 `sleep(`、`if(`、单引号等注入特征；审计日志中同一 Cookie 值含 shell 元字符。
- 运营：代码审计规则扫描 `exec.Command` 的字符串拼接；WAF 对表单与 Cookie 中的 shell 元字符告警。
