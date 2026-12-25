---
id: web-java-component-tomcat-accesslog-get-plaintext-password-harvest
title: 任意文件读取下载 Tomcat access_log：从 GET 登录请求批量收割明文账号口令接管平台
type: scenario
domain: web
path: web/java/component/tomcat
technique: access-log-get-plaintext-credential-harvest
tags:
- tomcat
- access-log
- arbitrary-file-read
- credential-harvest
- get-parameter
- plaintext-password
- logging
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:19:33+08:00'
  notes: 已对照原文核对：getPic?path= 未授权穿越读 /root/.bash_history 定位 Tomcat 绝对路径、localhost_access_log 中 GET /login?userName=..&userPassword=.. 明文行、Python 按天批量下载日志并收割约 18 万行凭据，与原文及图 8-11 一致；与 token-leak 卡同 %r sink 但载荷类型（明文账密海量收割 vs 单 token 重放）与利用方式不同，独立成卡成立。原文最终 GetShell 依赖后续其他漏洞，卡内已声明范围。
url: /docs/web/java/component/tomcat/web-java-component-tomcat-accesslog-get-plaintext-password-harvest/
draft: false
kb_aliases:
- Tomcat access_log 明文密码
- 访问日志捞登录账号口令
- getPic 任意文件读取组合技
- localhost_access_log 口令收割
---

## 一句话结论

Tomcat 的 `AccessLogValve` 用 `%r` 把完整请求行（含 query string）按天写入 `$CATALINA_HOME/logs/localhost_access_log.YYYY-MM-DD.txt`；当业务登录走 GET、口令以 `userName=...&userPassword=...` 放在 URL 里时，任何能把任意文件读取指向 logs 目录的攻击者都可以批量下载历史日志、正则提取海量明文账号口令，再逐个登录接管平台账户。文中案例即由未授权头像接口 `getPic?path=` 的 `../` 穿越读日志，批量收割约 18 万行核心平台账号明文口令。

## 原理

- 常见 `AccessLogValve` 的 pattern 形如 `%h %l %u %t "%r" %s %b`，其中 `%r` 是请求首行，包含 method、完整 URI（带 `?` 后的全部查询参数）与协议版本。登录请求若为 `GET /login?userName=admin&userPassword=123456`，账号口令就原样落到日志。
- 即使站点对用户侧使用 HTTPS，TLS 在 Tomcat/前置代理处已终结，Tomcat 看到的是明文 URL；日志记录的是解密后的请求行，因此口令以明文持久化在磁盘上。
- 访问日志是纯文本、按日期滚动、往往保留数月，天然积累全站用户的历史登录记录；口令复用率高，收割到的凭据大部分仍有效，这就是"一次文件读取 → 全站账户接管"的放大效应。
- 文中入口是未鉴权的头像/图片接口：`/system/common/getPic?path=` 直接拼接读取文件（`path=/../../../../.../etc/passwd` 即命中），说明该接口既未做鉴权也未做路径归一化/白名单——文件读取原语与 Tomcat 日志落盘两点叠加即成立。
- 定位日志路径不需要盲猜：同一文件读取先读 `/root/.bash_history` 与 `/home/<admin>/.bash_history`，其中 `ps -ef|grep tomcat`、`cd /usr/local/apache-tomcat-8.5.50/bin` 一类命令直接暴露 Tomcat 安装绝对路径，再拼 `logs/localhost_access_log.*.txt` 即可。

## 触发条件

- Tomcat 的 `AccessLogValve` 开启且 pattern 含 `%r`（默认配置即会记录完整请求行）。
- 业务登录接口接受 GET 传参（登录表单 `method="get"`，或前端 `location.href='/login?userName=..&userPassword=..'`），凭据出现在 URL。
- 存在可读到 `$CATALINA_HOME/logs` 的任意文件读取原语（本案例为无鉴权图片接口路径穿越；同理下载接口、日志预览、SSRF `file://` 等），读取进程对日志文件有读权限。
- 日志保留期内有真实用户登录记录，且被收割的账号未被锁定/改密。

## 利用步骤

1. 用 `path=/../../../../etc/passwd` 验证未授权文件读取，并从 `/etc/passwd` 收集用户与家目录。
2. 读 `/root/.bash_history` 或管理员用户 `.bash_history`，检索 `tomcat`、`catalina`、`ps -ef`、`cd ` 等记录，拿到 Tomcat 部署绝对路径（如 `/usr/local/apache-tomcat-8.5.50`）。
3. 读取近期日志确认格式：`GET /<app>/login?userName=...&userPassword=...&login_type=1 HTTP/1.1`，记录登录接口路径与参数名。
4. 写脚本按日期枚举批量下载全部 `localhost_access_log.YYYY-MM-DD.txt`（接口支持绝对路径时直接拼日志绝对路径）。
5. 正则提取去重 `userName=[^&]+&userPassword=[^&]+`，得到"账号-明文口令"字典；对核心平台批量尝试登录（注意限速，避免锁定）。
6. 用有效账号登录后台，借后台功能继续找上传/模板等漏洞扩大战果（文中最终 GetShell 依赖后续其他漏洞，本卡只对"文件读取→日志→凭据→登录"这段负责）。

## PoC

```text
# 1) 定位 Tomcat 路径的历史记录（通过任意文件读取）
GET /system/common/getPic?path=/../../../../root/.bash_history HTTP/1.1

# 2) 读访问日志（层级按实际部署深度调整）
GET /system/common/getPic?path=/../../../../../../../../usr/local/apache-tomcat-8.5.50/logs/localhost_access_log.2023-10-25.txt HTTP/1.1
```

```text
# 日志中的登录行（示意）
10.0.0.1 - - [25/Oct/2023:08:09:19 +0800] "GET /app/login?userName=admin&userPassword=123456&login_type=1 HTTP/1.1" 200 37
```

```bash
# 3) 批量提取账号口令（下载到本地后）
grep -hoE 'userName=[^&]+&userPassword=[^&]+' localhost_access_log.*.txt | sort -u
```

## 变体与关联

- 凭据类型变体：日志中除明文账号口令外还可能有 token、session id、一次性票据、分享链接凭据（参见 [[web-java-component-tomcat-accesslog-token-leak-backend-login]]，本篇与其差异在于"GET 登录口令人海收割"而非单个 token 重放）。
- 日志来源变体：nginx/Apache access log、Spring Boot access log、应用 logback DEBUG 日志同样会记录 GET 参数；Tomcat `appBase` 为空导致 logs 目录可直接经 HTTP 读取时无需文件读取即可下载（[[web-java-component-tomcat-appbase-empty-webroot-mapping]]）。
- 读日志入口变体：下载接口 `path/fileName` 穿越、图片接口 `path` 穿越、分号路径参数绕过 `.log` 拦截（[[web-java-component-tomcat-semicolon-path-param-access-bypass]]）。
- 关联：[[web-generic-file-inclusion-base64-filename-traversal-download]]（借 `.bash_history` 发现凭据与 Web 路径的通用思路）、[[web-generic-file-inclusion-download-path-abs-read-shadow-ssh]]（同类文件读取→凭据→登录链）。

## 检测与防御

- 检测：文件读取接口连续请求 `/etc/passwd`、`.bash_history`、`logs/localhost_access_log.*.txt`；访问日志中出现大量 `userName=`/`userPassword=` 的 GET 登录行；同一来源对多账号高频登录（撞库特征）。
- 防御：登录必须 POST 且禁止口令进 URL；Tomcat `AccessLogValve` pattern 不要用 `%r`，改用 `%m %U %H`（不含查询串），或对敏感参数在日志层脱敏；日志目录最小权限、与 Web 进程账户隔离。
- 防御：修复文件读取（鉴权 + `realpath` 归一化 + 根目录白名单）；日志保留期最小化并加密归档；发现日志暴露后强制相关账号改密。
