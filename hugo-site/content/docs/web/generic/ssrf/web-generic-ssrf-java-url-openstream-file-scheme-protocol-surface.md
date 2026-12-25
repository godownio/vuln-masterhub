---
id: web-generic-ssrf-java-url-openstream-file-scheme-protocol-surface
title: Java URL/URLConnection SSRF 协议面：new URL(url).openStream() 按 sun.net.www.protocol 走全协议，file:// 直接任意文件读取；gopher 不可用且 302 重定向要求协议一致
type: scenario
domain: web
path: web/generic/ssrf
technique: java-url-openstream-protocol-surface-file-read
tags:
- web
- ssrf
- java
- urlconnection
- openstream
- file-scheme
- file-read
- protocol-surface
- redirect
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1524
  verified_at: '2026-12-22T10:49:18+08:00'
  notes: 已对照原文核对：协议面（sun.net.www.protocol 全协议 vs Http 客户端仅 http/https）、file:// 任意文件读取、gopher 不可用、302 跟随要求协议一致、白盒四类 sink 与修复要点均与原文一致；无图；原文无版本表述，未设 affected_versions。
url: /docs/web/generic/ssrf/web-generic-ssrf-java-url-openstream-file-scheme-protocol-surface/
draft: false
kb_aliases:
- Java SSRF file 协议任意文件读取
- new URL(url).openStream SSRF
- Java URL 协议面
- sun.net.www.protocol
- Java SSRF gopher 不支持
- Java SSRF 302 协议一致
- URLConnection 全协议 SSRF
- 下载接口 SSRF
---

## 一句话结论

当 Java Web 应用把用户可控的 URL 直接交给 `new URL(url).openStream()` / `openConnection()`（`java.net.URL` / `URLConnection`，而不是 HttpClient、OkHttp、HttpURLConnection 这类 HTTP-only 客户端）且未限制协议时，JDK 的 `sun.net.www.protocol` 处理器全部生效：`file:` 可直接读取服务器任意文件（`file:///etc/passwd` 随响应回显），`http(s):` 可用于内网端口探测；而 `gopher:` 不在协议面内（`MalformedURLException: unknown protocol: gopher`），且 Java 的 302 自动跟随要求重定向目标协议与原协议一致，无法借 302 把协议切换成 gopher，因此该 SSRF 的利用面通常是「file 协议任意文件读取 + http 端口探测」。

## 原理

- **协议面由发起请求的客户端类决定**：从 `import sun.net.www.protocol` 可以看到 JDK 默认注册的协议是 `file`、`ftp`、`mailto`、`http`、`https`、`jar`、`netdoc`。`URL`/`URLConnection` 会按 URL 的 scheme 选择对应 `URLStreamHandler`，因此上述协议全部可用；而类名带 Http 语义的客户端（`HttpURLConnection`、Apache `HttpClient`、fluent `Request`、OkHttp）只支持 http/https。
- **漏洞形态**：业务代码把请求参数直接传给 `new URL(url).openStream()`，再把 InputStream 原样写回响应。原文示例（Spring Boot 下载接口 `/download?url=`）的核心语句是：
  ```java
  String url = request.getParameter("url");
  ...
  u = new URL(url);
  inputStream = u.openStream();
  while ((length = inputStream.read(bytes)) > 0) {
      outputStream.write(bytes, 0, length);
  }
  ```
  没有协议白名单与主机校验时，`file:///etc/passwd` 被 `FileURLConnection` 打开，文件内容直接作为下载内容回显。
- **为什么 gopher 不行**：JDK 的 `sun.net.www.protocol` 里没有 gopher 处理器，`new URL("gopher://...")` 直接抛 `MalformedURLException: unknown protocol: gopher`。这与 PHP curl（支持 gopher/dict）的 SSRF 面差异很大。
- **为什么 302 也不能升级协议**：`HttpURLConnection.followRedirect()` 读到 `Location` 后先 `new URL(var2)` 构造目标（未知协议在此抛异常），随后显式比较 `this.url.getProtocol().equalsIgnoreCase(var3.getProtocol())`，不一致即不跳转。所以 Java 默认自动重定向只在同一协议内跟随，攻击者控制的 302 服务器无法把 http 请求转成 gopher——原文实测 302 到 gopher 仍报 `unknown protocol: gopher`。
- **利用边界**：原文结论是「Java 的 SSRF 利用方式比较局限：利用 file 协议任意文件读取；利用 http 协议端口探测」。
- **白盒视角**：原文把发起网络请求的写法归为四类 sink：fluent `Request.Get(url).execute()`、`new URL(url).openStream()`、HttpClient `client.execute(httpGet)`、`URLConnection/HttpURLConnection url.openConnection()`；其中只有 URL/URLConnection 路径会放开 file 等非 HTTP 协议。
- **修复要点（原文）**：限制协议为 http/https；URL 白名单（用 Guava `InternetDomainName.from(host).topPrivateDomain()` 取一级域名与白名单比较）；由于 Java 的 302 跟随本就要求协议一致，无需额外限制 302 重定向。

## 触发条件

- Java 应用接收用户可控 URL（下载、抓取、预览、图片、Webhook 校验等），直接用 `new URL(url).openStream()` 或 `url.openConnection()` 发起请求；
- 未把协议限制为 http/https，也未做主机/内网地址校验；
- 读取到的字节流被写回响应或可被其他方式回读（原文为下载接口直接回显）；
- 进程对目标文件有读权限。

## 利用步骤

1. 找到接收 url 参数的抓取/下载接口（原文为 `/download?url=`）。
2. 先用 `http://<可控地址>/` 确认服务端代发请求且响应回显。
3. 用 `file:///etc/passwd` 验证任意文件读取；Windows 目标可用 `file:///C:/Windows/win.ini`。
4. 用 `http://127.0.0.1:<port>/` 做内网端口探测（连接成功/失败、响应内容差异）。
5. 读取应用配置、源码、`/proc/self/environ` 等敏感文件。
6. 若计划用 gopher 打 Redis/FastCGI：Java URL 默认不支持（`unknown protocol: gopher`），302 也不能切换协议，需要另找支持 gopher 的客户端或别的入口。

## PoC

```http
GET /download?url=file:///etc/passwd HTTP/1.1
Host: target:8080
```

返回体即 `/etc/passwd` 内容（响应头 `content-disposition` 按 URL 末段文件名生成附件名）。

对照：gopher 不可用。

```http
GET /download?url=gopher://127.0.0.1:6379/_INFO HTTP/1.1
Host: target:8080
```

```text
java.net.MalformedURLException: unknown protocol: gopher
```

对照：302 跳转到 gopher 仍不可用（攻击者服务器返回 `Location: gopher://...`）。

```text
# followRedirect 内 new URL("gopher://...") 抛异常
java.net.MalformedURLException: unknown protocol: gopher
```

## 变体与关联

- **协议变体**：`file:` 之外，`ftp:`、`jar:`、`netdoc:`、`mailto:` 同样在 JDK 默认协议面内（原文只列出协议清单，未展开其利用）；`http(s):` 面可用于内网服务/端口探测。
- **客户端差异**：换成 `HttpURLConnection`/HttpClient/OkHttp 后只剩 http/https（仍可打内网与云元数据），只有 `URL`/`URLConnection` 路径放开 file 面。
- **黑名单绕过**：应用若加了协议黑名单，可借 `url:file://` 前缀的解析差异绕过，见 [[web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read]]；带图片后缀校验时可用 URL fragment 绕过，见 [[web-generic-ssrf-java-file-url-fragment-suffix-avatar-read]]。
- **具体应用面**：图片代理接口 file 读取见 [[web-generic-ssrf-image-proxy-url-param-file-scheme-arbitrary-read]]；`new URL`/`openConnection` 回显 SSRF 见 [[web-generic-ssrf-fe-proxyservletutil-url-echo]]。
- **与其他语言的差异**：PHP curl、Python urllib 等支持 gopher，Java URL 不支持；Java 侧不能照搬 gopher 打 Redis/FastCGI 的套路。
- **白盒 sink 清单**：见 [[code-analysis-sast-java-ssrf-five-http-client-sink-inventory]]。

## 检测与防御

- **协议白名单**：只允许 http/https（`java.net.URI` 解析后校验 scheme，或使用只注册 http/https 处理器的客户端）。
- **主机白名单**：`InternetDomainName.from(host).topPrivateDomain()` 取一级域名后与白名单比对（原文修复示例，Guava）。
- **内网地址校验**：解析后禁止私网/回环/链路本地/云元数据地址，并在连接时校验实际 IP（防 DNS rebinding）。
- **不要依赖 302 行为做防护**：Java 默认同协议跟随，302 仍可跳到内网 http；同时它也不能阻止本来就不可用的 gopher。
- **检测**：请求参数出现 `file:`、`ftp:`、`jar:`、`netdoc:` 等非 http(s) scheme；响应体出现 passwd/配置文件特征；对 127.0.0.1 或内网网段的异常出站。
