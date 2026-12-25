# HTTP 请求走私

## 这层是什么

CL/TE、TE/TE、HTTP/2 降级与利用。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache mod_rewrite 代理场景 RewriteRule 目标参数 CRLF 注入：URL 编码的 %0d%0a 在转发时解码成新请求头，绕过 RequestHeader unset](web-generic-http-smuggling-apache-rewriterule-crlf-header-injection-bypass.md) | verified | high | 2026-11-14 |
| [Apache Traffic Server 接受冒号前带空格的 Content-Length 而后端忽略（CVE-2018-8004）：隐藏请求体 + 不完整请求吸收后续查询 + 缓存投毒](web-generic-http-smuggling-ats-header-name-space-cl-cache-poisoning.md) | verified | medium | 2026-12-14 |
| [Apache Traffic Server 缓存命中时忽略 GET 的 Content-Length（CVE-2018-8004）：请求体被当作后续请求，响应队列错位并可投毒](web-generic-http-smuggling-ats-cache-hit-ignores-content-length.md) | verified | medium | 2026-12-14 |
| [Apache Traffic Server 超长 header 请求拆分（CVE-2018-8004）：65535 字节 X 头让 ATS 7 把内嵌请求当作独立请求](web-generic-http-smuggling-ats-huge-header-request-splitting.md) | verified | medium | 2026-12-14 |
| [CL.0 请求走私：后端忽略 Content-Length 时前端/后端请求边界不一致](web-generic-http-smuggling-cl0-backend-ignores-content-length.md) | verified | high | 2026-11-12 |
| [CL.CL 双 Content-Length 请求走私：前端按第一个长度放行、后端按第二个截断，剩余字节成为下一请求前缀](web-generic-http-smuggling-cl-cl-duplicate-content-length.md) | verified | medium | 2026-12-14 |
| [CL.TE 基础请求走私：前端按 Content-Length 放行整包、后端按 chunked 在 0 块终止，剩余字节成为下一请求前缀](web-generic-http-smuggling-cl-te-basic-chunk-prefix.md) | verified | high | 2026-11-12 |
| [Content-Encoding 压缩请求体：WAF 不解码而后端解码导致请求体检查绕过](web-generic-http-smuggling-content-encoding-request-body-waf-bypass.md) | verified | high | 2026-11-05 |
| [CVE-2022-31813：Apache mod_proxy 逐跳 Connection 头导致 X-Forwarded-* 被丢弃，伪造客户端 IP/Host 绕过信任](web-generic-http-smuggling-apache-modproxy-hop-by-hop-drop-xforwarded-spoof.md) | verified | high | 2026-11-14 |
| [eBPF tc ingress 逐包关键字过滤绕过：TCP 分段打散 "flag" + TCP 头 0x25 随机丢包下 Range 小步重试](web-generic-http-smuggling-ebpf-tc-header-scan-percent-random-drop.md) | verified | medium | 2026-11-06 |
| [eBPF TC 无状态防火墙绕过：TCP 分段与 HTTP Range 双向规避](web-generic-http-smuggling-ebpf-tc-stateless-keyword-bypass.md) | verified | high | 2026-11-05 |
| [F5 BIG-IP CVE-2023-46747：AJP 请求走私到 /tmui/Control/form 未授权创建管理员，再经管理 API 执行命令](web-generic-http-smuggling-ajp-f5-bigip-cve-2023-46747-auth-bypass-rce.md) | verified | high | 2026-11-13 |
| [F5 BIG-IP iControl REST CVE-2022-1388：Connection 逐跳头剥掉 X-F5-Auth-Token 绕过双层认证，/mgmt/tm/util/bash 以 root 执行命令](web-generic-http-smuggling-f5-bigip-cve-2022-1388-hop-by-hop-auth-bypass-rce.md) | verified | high | 2026-11-15 |
| [H2.CL 请求走私：前端降级 HTTP/2 时复用客户端注入的 Content-Length，后端按 CL=0 把剩余字节当下一请求](web-generic-http-smuggling-h2-cl-downgrade-injected-content-length.md) | verified | high | 2026-11-12 |
| [H2.TE 请求走私：HTTP/2 请求携带 transfer-encoding: chunked，前端未剥离即降级导致后端按分块解析错位](web-generic-http-smuggling-h2-te-downgrade-chunked.md) | verified | high | 2026-11-12 |
| [HAProxy CVE-2021-40346：Content-Length 头名整数溢出走私，绕过前端 ACL 访问内部 dev 子域](web-generic-http-smuggling-haproxy-cve-2021-40346-content-length-overflow.md) | verified | medium | 2026-11-08 |
| [HTTP/2 头值 CRLF 注入走私：前端剥离正常 TE 头却放过头值里的 \r\nTransfer-Encoding，降级后后端恢复分块解析](web-generic-http-smuggling-h2-crlf-header-value-te-bypass.md) | verified | high | 2026-11-12 |
| [HTTP/2 请求拆分（CRLF 注入）：在头值里塞入完整请求行，利用前端补齐的 \r\n\r\n 让后端把一次请求拆成两个](web-generic-http-smuggling-h2-request-splitting-crlf-host-header.md) | verified | high | 2026-11-12 |
| [HTTP/2 请求隧道 + 缓存投毒：把 JSON 端点的反射 XSS 嵌进 text/html 外层响应并缓存，访问主页即执行](web-generic-http-smuggling-h2-request-tunnelling-cache-poisoning-xss.md) | verified | high | 2026-11-12 |
| [HTTP/2 请求隧道绕过前端访问控制：走私嵌套请求并伪造前端内部认证头，读取 /admin 执行管理员操作](web-generic-http-smuggling-h2-request-tunnelling-access-control-bypass.md) | verified | high | 2026-11-12 |
| [Jetty HTTP 请求走私三变体：HTTP/0.9 携带 Range、双 Content-Length、64 位 chunk size 截断（CVE-2017-7656/7657/7658）](web-generic-http-smuggling-jetty-http09-double-cl-chunk-size-truncation.md) | verified | high | 2026-11-15 |
| [Netty <4.1.42 请求头名空格解析差异（CVE-2019-16869）：ELB 忽略 Transfer-Encoding : chunked、Netty 按 TE 解析形成 CL.TE 走私](web-generic-http-smuggling-netty-header-name-space-cl-te.md) | verified | medium | 2026-12-14 |
| [Nginx error_page 未消费请求体走私（CVE-2019-20372）：负载均衡前置时把请求体解析为下一请求，读取隐藏 vhost 页面](web-generic-http-smuggling-nginx-error-page-unconsumed-body-cve-2019-20372.md) | verified | medium | 2026-11-15 |
| [Pound < 2.8a 请求走私（CVE-2016-10711）：双 Content-Length 取首个头、TE 与 CL 共存按先读到的头定优先级、Transfer-Encoding: chunked, zorg 不报 400、obs-fold 原样转发](web-generic-http-smuggling-pound-cve-2016-10711-parsing-differential.md) | verified | high | 2026-12-17 |
| [Pound 头名 NUL 字节跨行拼接走私（CVE-2016-10711）：Content-\0dummy: foo 与下一行 length: 56 拼成 Content-length: 56，Transfer-\0Mode: magic 与 Encoding: chunked 拼成 Transfer-Encoding](web-generic-http-smuggling-pound-nul-header-name-concatenation.md) | verified | high | 2026-12-17 |
| [TE.CL 基础请求走私：前端按 chunked 在 0 块截断、后端按 Content-Length 继续读取，剩余体字节成为下一请求](web-generic-http-smuggling-te-cl-basic-chunk-prefix.md) | verified | high | 2026-11-12 |
| [TE.TE 请求走私：重复/畸形 Transfer-Encoding 头诱导一端忽略分块解析，退化为 CL.TE 或 TE.CL](web-generic-http-smuggling-te-te-obfuscated-transfer-encoding.md) | verified | high | 2026-11-12 |
| [Tomcat CVE-2021-33037：HTTP/1.0 请求忽略 Transfer-Encoding，与前端代理形成 TE-CL 请求走私](web-generic-http-smuggling-tomcat-http10-te-ignored-differential.md) | verified | high | 2026-11-17 |
| [Transfer-Encoding: chunked 分块传输绕过 WAF 请求体检测：SQLi 载荷藏进 chunk 数据](web-generic-http-smuggling-chunked-waf-body-inspection-bypass.md) | verified | medium | 2026-11-13 |
| [Transfer-Encoding: chunked,1 畸形分块值绕过 WAF 请求体检测：WAF 不识分块、后端照常 de-chunk，放行 WebLogic wls-wsat XML 攻击载荷](web-generic-http-smuggling-transfer-encoding-chunked-suffix-waf-bypass.md) | verified | medium | 2026-11-16 |
| [Varnish HTTP/1 管线残留：CL body 后的第二请求被复用连接转发（CVE-2022-23959 补丁路径正交）](web-generic-http-smuggling-varnish-pipeline-cl-residual.md) | verified | medium | 2026-11-05 |
| [WebSocket 升级请求走私：反向代理误判握手成功保持连接，客户端发 HTTP 直达后端访问内部 REST API](web-generic-http-smuggling-websocket-upgrade-proxy-mismatch.md) | verified | medium | 2026-11-15 |
| [响应队列中毒（H2.TE）：走私完整请求让后端多发一个响应，劫持后续用户的响应并捕获管理员会话](web-generic-http-smuggling-h2-response-queue-poisoning-session-capture.md) | verified | high | 2026-11-12 |
| [基于暂停的请求走私：利用后端读取超时在前端/后端连接上注入请求前缀](web-generic-http-smuggling-pause-based-desync-timeout.md) | verified | high | 2026-11-12 |
| [多层 CDN/代理链走私（CDN Chaining）：同厂商双层 Akamai 之间也能 desync 并在受害站 CDN 网络内投递他站内容；SaaS 多租户共用前端时可把请求路由到同平台其他系统](web-generic-http-smuggling-cdn-chain-layered-desync-cross-tenant.md) | verified | low | 2026-12-15 |
| [多成员 gzip 请求体解压范围错位：网关校验首 member、后端执行全部 member](web-generic-http-smuggling-gzip-multi-member-decompression-differential.md) | verified | high | 2026-11-04 |
| [客户端去同步（CSD）：浏览器 fetch 走私前缀污染连接并泄露受害者 Cookie](web-generic-http-smuggling-client-side-desync-cookie-leak.md) | verified | high | 2026-11-12 |
| [捕获其他用户请求：走私一个 Content-Length 大于实际 body 的存储型 POST，让下一受害请求被拼进评论字段并回显其 Cookie](web-generic-http-smuggling-capture-victim-requests-oversized-cl.md) | verified | high | 2026-11-12 |
| [探测前端请求重写并伪造内部头：走私 POST 让后端把下一请求的已重写头回显为参数值，再带该 IP 头访问 /admin](web-generic-http-smuggling-front-end-rewrite-probe-header-spoof.md) | verified | high | 2026-11-12 |
| [未知 Transfer-Encoding 解析差异走私：代理按 chunked 截断、Flask 按 Content-Length 读全 body 绕过 WAF](web-generic-http-smuggling-unknown-te-cl-differential.md) | verified | high | 2026-11-06 |
| [空 Content-Length + TE chunked 解析差异：前置代理拦截 /admin，走私第二个 GET 到后端渲染路由](web-generic-http-smuggling-empty-cl-chunked-admin-bypass.md) | verified | medium | 2026-11-06 |
| [自定义二进制协议 uint16 长度截断走私：超 65535 字节 body 使长度字段溢出，残余字节被后端当作新请求帧](web-generic-http-smuggling-custom-h111-uint16-length-truncation-pipeline.md) | verified | high | 2026-12-11 |
| [请求走私投递反射型 XSS：把恶意 User-Agent 藏进走私请求，让下一受害者的响应执行脚本](web-generic-http-smuggling-reflected-xss-delivery.md) | verified | high | 2026-11-12 |
| [请求走私改 Host 头跨虚拟主机直达内部 API：补 X-Forwarded-Proto 修正重定向、缺外网标记头即被当内网请求，伪造服务网关身份头拿下内部接口](web-generic-http-smuggling-host-header-internal-vhost-api-takeover.md) | verified | high | 2026-12-15 |
| [请求走私的差分响应确认：走私一个 GET /404 前缀，使紧随其后的正常请求返回 404](web-generic-http-smuggling-differential-response-confirmation.md) | verified | high | 2026-11-12 |
| [请求走私的时间延迟检测：构造后端等待不完整 chunk 的请求，以响应耗时判定 CL.TE/TE.CL](web-generic-http-smuggling-time-delay-detection.md) | verified | high | 2026-11-12 |
| [请求走私绕过前端访问控制：把带 Host: localhost 的 GET /admin 藏进 chunk，并用尾部 Content-Length 吸收后续请求头](web-generic-http-smuggling-front-end-acl-bypass-smuggled-request.md) | verified | high | 2026-11-12 |
| [走私伪造 mTLS 客户端证书身份头：前端校验并注入 X-SSL-CLIENT-CN，走私请求绕过覆盖直接以 administrator 到达后端](web-generic-http-smuggling-client-cert-cn-header-spoof.md) | verified | medium | 2026-11-12 |
| [连接状态攻击绕过 Host 校验：同一 keep-alive 连接先合法请求再打内网](web-generic-http-smuggling-host-connection-state-bypass.md) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
