---
id: web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read
title: Java URLConnection 协议黑名单绕过：URL 构造器剥离前导 `url:`，用 `url:file://` 绕过 `^(file|netdoc|jar|ftp|mailto)` 校验实现任意文件读取与目录列举
type: scenario
domain: web
path: web/generic/ssrf
technique: java-url-prefix-strip-protocol-blacklist-bypass
tags:
- java
- ssrf
- protocol-bypass
- urlconnection
- url-prefix
- blacklist
- file-read
- directory-listing
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V980
  verified_at: '2026-11-20T23:36:30+08:00'
  notes: 已对照原文全文与6张图片核对：正则^[file|netdoc|jar|ftp|mailto]大小写不敏感、URL构造器regionMatches剥离url:前缀（start+=4）后提取协议、url:file:///etc/passwd成功而file://被拒（图01/02）、url:file:///列根目录（图03）、url:file:///proc/self/environ泄露SECRET与JAVA_VERSION=8u265（图04）均与原文一致；file/netdoc可列目录与原文一致；卡内无sources/URL/文章ID，wiki链接均存在；与pojo-getter-uriprefix、image-proxy-file-scheme等卡为不同场景，dedup related 成立。原文未写受影响版本区间，未设affected_versions。未验证点：未在真实Java8环境复跑。
url: /docs/web/generic/ssrf/web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read/
draft: false
kb_aliases:
- url:file://
- Java url: 前缀绕过
- URL 构造器剥离 url: null
- URLConnection 协议黑名单绕过
- SSRF 转任意文件读取
- netdoc 列目录
- url:netdoc
---

## 一句话结论

Java 的 `URL` 构造器在解析字符串时会**先剔除前导的 `url:`**（`spec.regionMatches(true, start, "url:", 0, 4)` 后 `start += 4`），再提取协议名；因此当应用用正则黑名单拦截 `file`/`netdoc`/`jar`/`ftp`/`mailto` 等协议、随后把原始字符串直接交给 `new URL(...).openConnection().getInputStream()` 时，提交 `url:file:///etc/passwd` 即可让黑名单看到的是以 `u` 开头的字符串、而 URL 实际按 `file` 协议处理，从而把 SSRF 变成任意文件读取；`url:file:///` 还能直接列举目录，`netdoc:` 同理，常被用来读取 `/proc/self/environ` 等内容泄露环境变量中的密钥。

## 原理

- **黑名单匹配发生在 URL 解析之前**：典型写法是 `Pattern.compile("^[file|netdoc|jar|ftp|mailto]", CASE_INSENSITIVE).matcher(url).find()`，直接对用户传入的原始字符串做前缀匹配；`url:file:///etc/passwd` 的首字符是 `u`，不在黑名单字符集合内（正常 `http`/`https` 的 `h` 同样不在），校验通过。
- **`URL` 构造器会剥离 `url:`**：`java.net.URL(URL context, String spec, URLStreamHandler handler)` 先去掉首尾空白，再执行 `if (spec.regionMatches(true, start, "url:", 0, 4)) { start += 4; }`，随后从新起点向后扫描到 `:` 提取协议名并小写化，交给对应协议的 `URLStreamHandler`。于是 `url:file:///etc/passwd` 被归一化为 `file:///etc/passwd`，`openConnection()` 得到 `FileURLConnection`，`getInputStream()` 返回文件内容。
- **为什么应用侧校验无法发现**：校验看的是原始 `urlString`，而协议识别发生在 `URL` 内部对归一化后的 spec 上；两者对同一字符串的"协议"理解不一致，属于典型的解析差异（parser differential）。应用即使调用了 `cleanUrl` 去空白，也不会改变 `url:` 前缀。
- **可读取面**：`file:` 可读任意进程有权限的文件，`file:///` 可列目录（FileURLConnection 对目录返回文件名列表）；JDK 的 `netdoc:` 协议同样能列目录/读文件。原文用 `url:file:///proc/self/environ` 读到了进程环境变量（包含 `SECRET` 与 JDK 版本），为后续反序列化利用提供了凭据与版本信息。
- **协议面背景**：Java 8 的 `URLConnection` 已移除 gopher，黑名单又挡掉 file/netdoc/jar/ftp/mailto 后，攻击者表面只剩 http/https；`url:` 前缀让被挡的本地协议重新可用，从而突破"只能访问 http"的限制。

## 触发条件

- Java 应用接收用户可控 URL，先做**基于原始字符串**的协议黑名单（尤其以协议名/首字母开头的正则或 `startsWith`），再交给 `new URL(url).openConnection().getInputStream()`（或 `URL.openStream()`）访问。
- 目标为 Java 8（或 `URL` 构造器保留 `url:` 剥离逻辑的 JDK 版本）；协议黑名单未在解析/归一化后做白名单校验。
- 进程对目标文件/目录有读权限；应用把响应内容回显或通过其他方式可观测（原文 ping 接口直接返回读取结果）。
- 常见入口：URL 预览/抓取、ping/telnet 测试、图片/远程资源加载、Webhook 校验等。

## 利用步骤

1. 先用普通 `file:///etc/passwd` 确认被拦截（响应为自定义拒绝文案或空）。
2. 换成 `url:file:///etc/passwd` 提交，观察是否返回文件内容；成功说明存在解析差异。
3. 用 `url:file:///`（或 `url:netdoc:///`）列举目录，定位 flag、配置、二进制等目标。
4. 读取 `/proc/self/environ`、`/proc/self/cmdline`、配置文件等，收集环境变量、启动参数与密钥（原文由此拿到 Devtools secret 与 JDK 版本）。
5. 结合其他漏洞（如 Spring Boot Devtools 反序列化）继续利用；若只需文件读取，直接取目标文件。

## PoC

```http
GET /pathneverguess?url=url:file:///etc/passwd HTTP/1.1
Host: target:40026

# 对照：直接 file:///etc/passwd 被黑名单拦截（返回 "please buy me a Java XD"）
# 绕过：URL 实际按 file: 处理，返回 /etc/passwd 内容
```

```http
GET /pathneverguess?url=url:file:/// HTTP/1.1
Host: target:40026

# 返回根目录列表（dockerfile、app.jar、catforflag、flag、home、...）
```

```http
GET /pathneverguess?url=url:file:///proc/self/environ HTTP/1.1
Host: target:40026

# 返回环境变量：SECRET=...、JAVA_VERSION=8u265 等
```

说明：原文为 CTF 环境（Spring Boot ping 接口），读取结果直接回显；未在真实目标复跑。

## 变体与关联

- **前缀变体**：`url:` 大小写不敏感（`URL:file://`、`uRl:file://` 均被剥离）；`jar:`、`ftp:`、`mailto:`、`netdoc:` 同样可借 `url:` 前缀重新启用，按目标可观测的协议面选择。
- **空白/封装变体**：`cleanUrl`/`URL` 都会裁剪首尾空白，`\turl:file://` 等写法可辅助绕过额外过滤；`url:` 也可与 `jar:file:` 等嵌套协议组合。
- **同类解析差异**：其它语言/库中"校验字符串协议、实际解析时归一化"的差异（如大小写 scheme、多余分隔符）见 `[[web-generic-ssrf-scheme-filter-case-and-delimiter-variant-bypass]]`。
- **后续利用**：本卡只覆盖文件读取原语；原文把泄露的 secret 用于 `[[web-java-framework-spring-boot-devtools-remote-restart-deserialization-jndi]]`。
- **边界**：应用若用 `URI`/`URL` 解析后再对归一化协议做白名单、或直接禁用 `file:` 协议处理器（自定义 `URLStreamHandlerFactory`、SecurityManager），本绕过失效。

## 检测与防御

- **校验顺序**：先用 `java.net.URI` 解析并对 `getScheme()` 做白名单（仅 http/https），再基于归一化结果建连接；不要用原始字符串做正则/`startsWith` 黑名单。
- **协议收敛**：自定义 `URLStreamHandlerFactory` 只注册 http/https，或使用受控 HTTP 客户端（Apache HttpClient/OkHttp）并禁止重定向到非 http(s)。
- **网络与权限**：出站默认拒绝；Web 进程最小权限、敏感文件与 `/proc/self/environ` 权限收紧；不把带密钥的环境变量暴露给应用进程（原文 secret 即从 environ 泄露）。
- **检测**：请求参数中出现 `url:`/`URL:`/`uRl:` 前缀或 `file:`、`netdoc:`、`jar:` 等协议字符串；响应体出现 `/etc/passwd`、目录列表、环境变量格式内容；同一接口短时间读取多个敏感路径。
