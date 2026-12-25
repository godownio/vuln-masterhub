---
id: web-generic-apache-rewrite-encoded-question-truncation-file-read
title: Apache RewriteRule 给用户路径拼 .html 后缀：捕获串里的 %3f 重写后还原为问号截断路径，直接读站点源码文件
type: scenario
domain: web
path: web/generic
technique: apache-rewrite-suffix-append-encoded-question-truncation
tags:
- apache
- mod-rewrite
- configuration
- file-read
- source-disclosure
- truncation
- web
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1087
  verified_at: '2026-12-12T19:12:05+08:00'
  notes: 已对照原文全文与4张图核对；robots.txt泄露httpd.conf、UA L1nk/条件下的RewriteRule拼接.html、/admin/usr/local/apache2/app/app.py%3f截断读源码与图3的200响应源码一致；Files绝对路径Deny未生效原文未解释，卡内已标注为现象未独立验证；SSTI竞态章节与既有已验证卡重复，skipped成立；无比赛名与泄漏字段
url: /docs/web/generic/web-generic-apache-rewrite-encoded-question-truncation-file-read/
draft: false
kb_aliases:
- Apache 重写 %3f 截断
- RewriteRule 后缀截断
- 编码问号截断路径
- httpd.conf 配置解析利用
- 重写追加 .html 绕过
- 源码泄露 任意文件读取
---

## 一句话结论

当 httpd.conf 里的 `RewriteRule` 把用户可控的 URL 捕获串拼上固定后缀（如 `/$1.html?secret=todo`）再内部重写时，在捕获串中放入 URL 编码问号 `%3f`：重写结果变成 `<用户路径>%3f.html?...`，Apache 解析新 URI 时把 `%3f` 还原成 `?`，路径在此截断，追加的 `.html` 与尾部参数都落入查询串——最终请求的文件正好是用户指定的那个路径，可借此读取 Web 映射范围内的任意文件（案例读到被 `<Files>` 拒绝的 Flask 源码）。

## 原理

- **存在缺陷的重写规则**（原文从 robots.txt 泄露的 httpd.conf）：
  ```apache
  RewriteEngine On
  RewriteCond "%{HTTP_USER_AGENT}" "^L1nk/"
  RewriteRule "^/admin/(.*)$" "/$1.html?secret=todo"
  ```
  规则把 `/admin/` 之后的全部内容捕获为 `$1`，再拼上 `.html` 后缀和固定 query 做内部重写。设计意图是让 `/admin/dashboard` 变成 `/dashboard.html?secret=todo`，即只暴露静态 HTML。
- **`%3f` 的截断作用**：请求 `/admin/usr/local/apache2/app/app.py%3f`（UA 以 `L1nk/` 开头触发规则）时，`$1 = usr/local/apache2/app/app.py%3f`，替换结果为 `/usr/local/apache2/app/app.py%3f.html?secret=todo`。Apache 在解析重写后的 URI 时把 `%3f` 解码为 `?`（路径分隔符），于是**路径在 `app.py` 处结束**，`.html` 和后面的 `?secret=todo` 都被当作查询串丢弃；服务器真正要取的文件是 `/usr/local/apache2/app/app.py`。
- **为什么能读到源码**：案例部署中重写结果以 `/` 开头、按站点根（根目录）解析，`/usr/local/apache2/app/app.py` 直接映射到磁盘上的同名文件，响应 200 并原样返回 Python 源码，泄露数据库口令、密钥、路由与后续漏洞点（如 SSTI）。
- **与 `<Files>` 拒绝的关系**：配置里另有 `<Files "/usr/local/apache2/app/app.py"> Deny from all` 试图禁止直接访问该文件，但案例请求仍返回 200。文章未解释原因；`<Files>` 按文件 basename 匹配，参数写成完整绝对路径时可能根本不会命中（属常见配置误区），也可能与重写后的内部请求路径相关。该点按原文现象记录，未独立验证。
- **共性**：这是“重写目标 = 用户输入 + 固定后缀”的拼接歧义：只要后缀拼接后的字符串在解析阶段还能被用户输入中的分隔符（`?`/`#` 的编码形式、空字节等）截断，攻击者就能让最终路径不等于“用户路径+后缀”，而是任意以用户输入开头的路径，从而访问设计上不该通过这条规则到达的文件。公开研究中有专门讨论此类 Apache 重写/URL 解析语义歧义的议题。

## 触发条件

- 目标 Apache 配置存在把用户可控路径捕获后拼接固定后缀的 `RewriteRule`（且攻击者可读到/推测出配置，如 robots.txt 泄露、默认配置、备份文件）。
- 重写结果以站点根为起点解析、能映射到目标文件所在的绝对路径（案例环境如此；通常与 DocumentRoot 指向 `/` 或存在对应 Alias 有关）。
- 用户输入中的 `%3f` 能在重写处理阶段保持编码形态，直到替换完成后才被解码为 `?`（案例 Apache 2.4.59 实测如此；不同版本/规则 flag 行为可能不同）。
- 触发条件（如 UA 前缀、Referer 等）可被攻击者满足。

## 利用步骤

1. 收集配置：访问 robots.txt、备份/泄露文件，确认 `RewriteRule` 的捕获模式、后缀拼接与触发条件（案例为 UA 以 `L1nk/` 开头）。
2. 选取要读取的绝对路径（案例 `/usr/local/apache2/app/app.py`），拼到规则匹配前缀之后，并把结尾用 `%3f` 包住：`/admin/usr/local/apache2/app/app.py%3f`。
3. 带上触发头（如 `User-Agent: L1nk/0.0`）请求；`%3f` 在重写后被还原为 `?`，追加的 `.html` 被截断丢弃，服务器返回目标文件内容。
4. 用同样方法读取其它文件（应用源码、配置、密钥，乃至系统文件，取决于根映射范围），从源码中继续找 SSTI/命令执行等漏洞。
5. 清理/记录请求，避免高频探测触发告警。

## PoC

```http
GET /admin/usr/local/apache2/app/app.py%3f HTTP/1.1
Host: target
User-Agent: L1nk/0.0 (Windows NT 10.0; Win64; x64)
Accept: text/html
```

```text
# 重写展开：
# /admin/usr/local/apache2/app/app.py%3f
#   -> /usr/local/apache2/app/app.py%3f.html?secret=todo
#   -> 路径截断为 /usr/local/apache2/app/app.py（200 OK，返回源码）
```

说明：请求依赖目标的具体重写规则（案例规则与路径如上）；不同 DocumentRoot/Alias 配置下可用于读取的路径范围不同。

## 变体与关联

- **截断符变体**：`%3f` 之外可尝试 `%23`（`#`）、编码空字节（旧版本）、多重编码 `%253f`，取决于重写后 URI 的解析阶段与 Apache 版本。
- **触发条件变体**：UA 条件可换成 Cookie/Referer/特定路径前缀等 `RewriteCond`；若规则对所有请求生效则无需额外头。
- **规则形态变体**：后缀换成 `.php`、`/index.html`、`?id=` 等同样可被截断；拼接点也可能是“前缀+用户输入”，此时用绝对路径/`..` 改变前缀语义。
- **关联**：`[[web-generic-nginx-missing-root-location-config-disclosure]]`（Web 服务器配置缺陷导致源码/文件泄露的同类）；`[[web-generic-http-smuggling-apache-rewriterule-crlf-header-injection-bypass]]`（同一 RewriteRule 机制的另一类滥用）；读到源码后的典型续链为 SSTI/任意文件包含类漏洞。
- **边界**：重写规则不拼接用户输入、对捕获串做严格白名单/转义、或重写后重新规范化路径（拒绝编码分隔符）时失效。

## 检测与防御

- **修复**：不要用“用户捕获串 + 固定后缀”直接构造重写目标；对捕获内容做白名单（如仅允许 `[A-Za-z0-9_-]+`），或改写为固定映射表；升级 Apache 并关注 mod_rewrite 相关的编码/解析修复。
- **配置加固**：`<Files>`/`<FilesMatch>` 使用 basename 或通配符而非绝对路径；敏感文件移出 Web 映射的根；DocumentRoot 不要指向 `/`；robots.txt 不要泄露内部路径与配置线索。
- **检测**：URL 中出现 `%3f`、`%23`、`%253f` 等编码分隔符并落在 `/admin/` 等重写前缀后；同一 UA 前缀的异常高频请求；响应中返回源码（`Server` 正常但内容为脚本/配置文本）；对 `.py`、`.conf`、`.bak` 等非预期静态文件的访问日志。
