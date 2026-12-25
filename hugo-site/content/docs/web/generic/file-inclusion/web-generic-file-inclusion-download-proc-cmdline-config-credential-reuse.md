---
id: web-generic-file-inclusion-download-proc-cmdline-config-credential-reuse
title: 任意文件下载 + /proc/self/cmdline 定位启动配置：下载 application-local.yml 取 MySQL/Redis/MongoDB/MQTT 凭据，密码复用登录 SSH root
type: scenario
domain: web
path: web/generic/file-inclusion
technique: arbitrary-file-download-proc-cmdline-config-path-credential-reuse
tags:
- file-download
- arbitrary-file-read
- path-traversal
- proc-cmdline
- spring-boot
- credential-leak
- password-reuse
- ssh
- linux
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1066
  verified_at: '2026-12-11T12:58:17+08:00'
  notes: 已对照原文与14张图核对，zipDownload缺path与type报错、type=1&path穿越下载etc passwd、bash_history无价值、sshd_config改端口、FOFA确认ssh与mysql开放、john破shadow无果、图09 URL证实读取proc self cmdline共220字节且图10内容含application-local.yml绝对路径、图11-12 Burp下载yml得到mysql等凭据、图13 MySQL 2002 10060失败、图14 SSH root复用口令成功，均与卡片一致；原文文字称cmdline为内核启动参数属笔误，卡片按截图纠正；dedup候选如OA下载读shadow、jar反编译审计等均非同链
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-download-proc-cmdline-config-credential-reuse/
draft: false
kb_aliases:
- zipDownload 任意文件下载
- path 参数目录遍历下载
- /proc/self/cmdline 泄露启动参数
- application-local.yml 下载
- Spring Boot 配置文件凭据泄露
- 数据库密码复用 SSH
- 凭据复用 root 登录
---

## 一句话结论

Spring Boot 站点的 `/zipDownload?type=1&path=...` 接口把 `path` 直接当服务器绝对路径读取并回传，可穿越下载 `/etc/passwd` 等系统文件；在不知道应用配置文件位置时，改读 `/proc/self/cmdline`（Web 进程自身的启动命令行），从中拿到 `application-local.yml` 的绝对路径再下载该 YAML，一次性获得 MySQL、Redis、MongoDB、MQTT 的账号密码；由于运维常跨服务复用口令，用这批密码逐个尝试 SSH root 登录，最终以 MongoDB 口令登录 root 拿下服务器。

## 原理

- **下载接口的路径透传**：`zipDownload` 的 `path` 参数被直接交给文件读取逻辑并回传文件，未做 `realpath` 归一化、基准目录约束或后缀/白名单校验；`/../../..//etc/passwd` 这样的相对穿越即可读出系统任意可读文件（返回页面还带 `Content-Disposition: attachment; filename=...`）。参数缺失时 Spring 报 `Required String parameter 'path' is not present`，随后又提示缺 `type`，据此可枚举出完整参数组合。
- **`/proc/self/cmdline` 作为路径 oracle**：`/proc/<pid>/cmdline` 以 NUL 分隔导出进程启动命令行；Web 进程（Java/Spring Boot）的启动命令里常包含 `application-local.yml` 一类外置配置的绝对路径（`--spring.config.location`/`-Dspring.config...` 等）。不知道网站根路径、也不知道配置文件在哪时，先读 cmdline 就能把“猜测配置文件位置”变成“直接拿到绝对路径再下载”。（原文文字将其误称为内核启动参数，截图实际读取的是 `/proc/self/cmdline`。）
- **配置文件集中存放凭据**：外置 YAML 中 `spring.datasource` 的 `url/username/password` 以及自定义的 redis/mongodb/mqtt 段通常明文保存连接凭据；拿到一个下载原语即可一次收齐多套服务口令。
- **密码复用**：数据库端口虽开放但目标 MySQL 拒绝连接（客户端报 `2002 Can't connect ... (10060)`），数据库口令在此路径上用不上；但同一批口令被复用到 SSH，最终 MongoDB 段的口令与 root 的 SSH 口令相同，直接口令登录成功。凭据的价值不局限于它所属的那一个服务。
- **补充信息面**：`/etc/ssh/sshd_config` 可确认非默认端口与 `PermitRootLogin`；`/etc/shadow` 可尝试离线破解（本案 john 跑 rockyou 未出结果）；`.bash_history`、`.mysql_history` 等历史文件可提供额外线索。

## 触发条件

- 存在把用户输入路径直接用于读文件的下载/导出接口（如 `path`/`fileName` 参数），无路径白名单或归一化。
- Web 进程可读目标文件：`/proc/self/cmdline` 对自身进程天然可读；外置配置、SSH 配置等对服务账户可读。
- 启动命令中包含外置配置文件绝对路径（Spring Boot 外置配置、`--spring.config.location` 等常见部署方式）。
- 目标 SSH 允许 root 口令登录（`PermitRootLogin yes` + 口令认证），且存在跨服务复用的弱口令。

## 利用步骤

1. 从前端 JS/插件中发现可疑接口名（如 `zipDownload`），直接访问；按报错提示补齐参数：先 `path` 再 `type`。
2. 带穿越路径下载 `/etc/passwd` 验证任意文件下载：`type=1&path=/../../../../../../..//etc/passwd`。
3. 读取线索文件：`.bash_history`（无有价值命令）、`/etc/ssh/sshd_config`（得到 SSH 端口与 root 登录策略）、`.ssh/`、crontab 等；同时端口扫描确认 SSH 与 MySQL 对外开放。
4. 下载 `/etc/shadow` 用 john 离线破解（本案长时间无结果，转入下一步）。
5. 读 `/proc/self/cmdline`（约 220 字节），从 Java 启动命令中提取外置配置 `application-local.yml` 的绝对路径。
6. 用同一接口下载该 YAML，得到 MySQL/Redis/MongoDB/MQTT 多套账号密码及连接地址。
7. 先用数据库口令连 MySQL（本案连接超时/拒绝，不可达）；再拿这批口令逐个尝试 SSH `root@<host> -p <port>`，以 MongoDB 口令成功登录 root，服务器权限到手。

## PoC

```text
# 参数探测
GET /xxx/zipDownload                 -> Required String parameter 'path' is not present
GET /xxx/zipDownload?path=           -> Required String parameter 'type' is not present

# 验证任意文件下载
GET /xxx/zipDownload?type=1&path=/../../../../../../..//etc/passwd

# 读取进程启动参数，从中取配置文件绝对路径（响应约 220 字节，NUL 可能显示为空格）
GET /xxx/zipDownload?type=1&path=/../../../../../../..//proc/self/cmdline

# 下载外置配置，收集多服务凭据
GET /xxx/zipDownload?type=1&path=/../../../../../../..//<cmdline 中泄露的 application-local.yml 路径>

# 凭据复用
ssh root@<host> -p <sshd_config 中的端口>
```

## 变体与关联

- 同类下载接口读 shadow 与网卡配置再 SSH 登录的常规链见 [[web-generic-file-inclusion-download-path-abs-read-shadow-ssh]]；本卡新增的是「cmdline 定位配置文件 → 多服务凭据 → 跨服务口令复用」。
- `/proc` 下其他信息面：`/proc/self/environ` 读环境变量中的密钥/口令见 [[web-generic-file-inclusion-proc-1-environ-env-flag-read]]；同理可读 `/proc/self/status`、`/proc/self/maps` 辅助定位。
- 无 cmdline 可读时，替代路径：泄露的 Web 物理路径、`/proc/self/cwd`、`/proc/1/cwd`、`app.pid`、日志中的配置路径、`/etc/systemd/system/*.service` 的 ExecStart 等。
- 凭据获取后除 SSH 外，还可尝试数据库、Redis 未授权/弱口令、MQTT 匿名访问等；密码复用是跨服务横向的核心武器。

## 检测与防御

- 检测：下载接口参数出现 `../`、绝对路径、`/proc/`、`/etc/` 等；Web 进程读取 `/proc/self/cmdline`、`sshd_config`、`shadow` 等非业务文件（auditd/EDR 文件访问审计）；同一来源对下载接口的低频敏感文件请求与随后的 SSH 登录尝试。
- 防御：下载接口用文件 ID 映射代替路径；必须用路径时 `realpath` 归一化并校验基准目录/后缀白名单；Web 服务以专用低权账户运行，配置文件去掉其他用户读权限或改用密钥管理注入；SSH 禁止 root 口令登录、禁用口令认证、使用独立强口令；不同服务不复用密码。
