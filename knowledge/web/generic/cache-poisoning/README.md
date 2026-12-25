# Web 缓存投毒

## 这层是什么

缓存键、缓存欺骗与投毒链。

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
| [Apache Traffic Server 转发 URL fragment 但缓存键忽略它（CVE-2021-27577）：配合反代 # 编码为 %23 与后端 /../ 归一化，把任意响应缓存进其他缓存键](web-generic-cache-poisoning-ats-fragment-cache-key-mismatch.md) | verified | high | 2026-11-16 |
| [AppCache FALLBACK 未限制清单作用域：用户内容路径下的 manifest 把站点根路由劫持到攻击者页，Cookie Bomb 触发 500 落地](web-generic-cache-poisoning-appcache-fallback-scope-hijack.md) | verified | medium | 2026-11-17 |
| [CDN 按 URL 扩展名判定静态资源：注册 .js 后缀用户名让动态个人主页进入共享缓存，Vary: Cookie 未生效，带存储型 XSS 的页面被缓存后投毒管理员](web-generic-cache-poisoning-username-extension-static-cache-stored-xss.md) | verified | high | 2026-12-17 |
| [Chromium 缓存键 cn_ 绕过实现顶层文档 XSS](web-generic-cache-poisoning-chromium-cn-cache-key-xss.md) | verified | high | 2026-11-04 |
| [Drupal destination + X-Original-URL 的持久重定向劫持与嵌套缓存投毒：把任意静态 JS/下载路径缓存成 302 到攻击者；两阶段先用内部缓存毒化 /redir，再让外部缓存把 /download?v=1 存成该 302](web-generic-cache-poisoning-drupal-destination-x-original-url-persistent-redirect-nested-cache.md) | verified | high | 2026-12-21 |
| [Drupal 内置缓存的键缺陷：X-Original-URL 的路径入缓存键但其查询串未入键，向 /search/node?keys=<A> 发 X-Original-URL 指向 /search/node?keys=<B> 可把任意搜索结果缓存给所有访客](web-generic-cache-poisoning-drupal-internal-cache-x-original-url-query-string-poison.md) | verified | high | 2026-12-21 |
| [Fastly 主机校验与缓存键认 Fastly-host、回源路由认 Host：白名单校验被附加头绕过，把外部源的 HTML 缓存到白名单域实现跨源 XSS](web-generic-cache-poisoning-fastly-host-header-whitelist-confusion.md) | verified | medium | 2026-11-16 |
| [Host 头缓存投毒：重复 Host 让缓存响应引用攻击者脚本](web-generic-cache-poisoning-host-header-ambiguous-request.md) | verified | high | 2026-11-05 |
| [HTTP/0.9 让 Flask 内置服务器只回响应体：可控正文首行伪造 HTTP/1.0 200 OK 响应头，前端缓存照单全收形成缓存投毒/响应头注入](web-generic-cache-poisoning-http09-body-only-fake-response-headers.md) | verified | high | 2026-12-16 |
| [Nginx proxy_cache location /images + Tomcat ..; 归一化：/images/..;/index.jsp 让受害者带凭证的任意页面被缓存，匿名读取（Web 缓存欺骗）](web-generic-cache-poisoning-nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd.md) | verified | medium | 2026-12-17 |
| [Nginx 默认 proxy_cache_key 的缓存文件路径可预测：MD5($scheme$proxy_host$request_uri) 按 levels=1:2 分级落到 /tmp/mycache 下，诱管理员访问后即可用任意文件读拿到缓存内容](web-generic-cache-poisoning-nginx-default-proxy-cache-key-md5-levels-path-read.md) | verified | high | 2026-12-21 |
| [Open Graph og:url 缓存投毒劫持社交分享：另找可缓存页面、带同 session_id Cookie 让 CDN 放行缓存，并用 /cdn-cgi/trace 的 colo 定位社交爬虫所用边缘节点后就近投毒](web-generic-cache-poisoning-og-url-hijack-cdn-set-cookie-cache-rule-trace-colo-poison.md) | verified | high | 2026-12-21 |
| [Origin 头 CRLF 注入 + 服务端缓存投毒：IE/Edge 以 \r 作头终止符，缓存响应改 UTF-7 字符集形成存储型 XSS](web-generic-cache-poisoning-origin-crlf-ie-edge-utf7-xss.md) | verified | medium | 2026-12-14 |
| [UA 作为缓存键的定向缓存投毒：先用留言板 img 外带收集受害者 User-Agent，再用相同 UA 投毒 X-Host 引用的 tracking.js](web-generic-cache-poisoning-targeted-ua-cache-key-harvest.md) | verified | high | 2026-11-15 |
| [Varnish 未键 X-Forwarded-Host 缓存投毒 CDN 静态 JS：把客户端 Mustache 模板源改到攻击者服务器，用模板变量把管理员专属数据带进 onerror URL 外带](web-generic-cache-poisoning-xfh-varnish-cdn-js-mustache-template-exfil.md) | verified | medium | 2026-12-19 |
| [Vary: User-Agent 下的选择性缓存投毒：只污染指定浏览器/版本的缓存条目，可按已知受害者 UA 定向，或用常见 UA 列表覆盖多数访客并避开站点监控](web-generic-cache-poisoning-vary-user-agent-selective-targeted-poisoning.md) | verified | high | 2026-12-21 |
| [Web 缓存投毒测试流程：Param Miner 猜头找未键输入 → canary 评估影响面 → cache buster 隔离注入并复验是否入缓存 → 失败则映射缓存规则与寻找可缓存目标页](web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify.md) | verified | high | 2026-12-21 |
| [Web 缓存欺骗：CDN 静态判定与源站归一化错位](web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch.md) | verified | high | 2026-11-04 |
| [X-Forwarded-Scheme + X-Forwarded-Host 组合缓存投毒：诱导 301 到攻击者域，再缓存被投毒的 /resources/js/tracking.js 实现全站 XSS](web-generic-cache-poisoning-multi-header-scheme-host-redirect-js.md) | verified | high | 2026-11-15 |
| [X-Original-URL / X-Rewrite-URL 路径覆盖：Symfony/Zend 系 PHP 框架与 Drupal 支持的未键头，可绕过 WAF 直达 /admin，也让缓存键 URL 与内容路径错位（education 缓存里塞进 gambling 页面）](web-generic-cache-poisoning-x-original-url-x-rewrite-url-path-override-waf-bypass-content-swap.md) | verified | high | 2026-12-21 |
| [伪造 Wi-Fi AP 截获 HTTP 注入 JS + 浏览器缓存投毒：让 http://<路由器IP>/ 的假响应（无 X-Frame-Options、Cache-Control max-age=99936000/Expires 2050）在受害者仍连假 AP 时被浏览器按路由器源缓存，回到真路由器后 stage-1 JS 用 iframe 加载缓存页与路由器同源，绕过 SOP 与 X-Frame-Options](web-generic-cache-poisoning-browser-cache-fake-ap-router-origin-sop-bypass.md) | verified | medium | 2026-12-20 |
| [多租户 SaaS 路由投毒：平台用 X-Forwarded-Server / X-Forwarded-Host 而非 Host 选租户，攻击者注册自有租户页放 payload 后带 X-Forwarded-Host 以受害域名的 Host 取回并缓存该页，形成受害域 XSS](web-generic-cache-poisoning-multitenant-saas-x-forwarded-server-host-route-poisoning.md) | verified | high | 2026-12-21 |
| [按 Age 与 max-age 计算缓存过期窗口做“谨慎投毒”：在缓存条目过期瞬间成为首个带毒请求写入者，避免高流量轰炸与对全站访客的持续误伤](web-generic-cache-poisoning-age-max-age-expiry-window-discreet-first-request-poison.md) | verified | high | 2026-12-21 |
| [未键 X-Forwarded-Host 投毒页面 data.host：客户端 fetch 攻击者 JSON（CORS *）经 innerHTML 渲染触发 DOM-XSS 并被缓存](web-generic-cache-poisoning-unkeyed-host-dom-json-innerhtml-xss.md) | verified | high | 2026-12-13 |
| [未键 X-Forwarded-Host 污染客户端配置分发 API 的 URL 索引：被 NGINX 缓存的 /api/v1/ 响应把 recipe-list/action-list 全换成攻击者域名，海量客户端改为从攻击者拉取 recipes](web-generic-cache-poisoning-xfh-client-config-api-url-index-hijack-recipes.md) | verified | medium | 2026-12-21 |
| [未键 X-Forwarded-Host 注入 og:image meta 属性：闭合属性注入 <script> 的缓存投毒 XSS，no-cache 响应仍被 CDN 缓存，以 cache buster 参数隔离验证、DNS CNAME 确认 CDN](web-generic-cache-poisoning-xfh-og-image-meta-attribute-breakout-xss.md) | verified | high | 2026-12-21 |
| [未键头反射在属性里看不出用途时的发现手法：Burp 全局匹配替换给所有请求注入 X-Forwarded-Host 值 <Collaborator 域名> 并正常浏览，从浏览器自动发出的二次请求（如 /api/i18n/en）定位隐藏的客户端消费点](web-generic-cache-poisoning-unkeyed-header-collaborator-match-replace-discover-client-consumer.md) | verified | high | 2026-12-21 |
| [未键查询串/未键查询参数缓存投毒与参数隐藏：utm_content 不进缓存键，用「;」分隔符解析差异让缓存键与后端取值不一致](web-generic-cache-poisoning-unkeyed-query-parameter-cloaking.md) | verified | high | 2026-11-15 |
| [未键标头/未键 Cookie 缓存投毒：X-Forwarded-Host 决定 tracking.js 引用地址、fehost Cookie 反射进页面 JS，投毒主页缓存执行 XSS](web-generic-cache-poisoning-unkeyed-header-cookie-xss.md) | verified | high | 2026-11-15 |
| [组合缓存投毒：X-Original-URL 用 /setlang\cn 反斜杠绕过 Set-Cookie 不可缓存，再投毒 X-Forwarded-Host 的 JSON 翻译数据落地 XSS](web-generic-cache-poisoning-original-url-backslash-combined-json-lang-xss.md) | verified | high | 2026-12-13 |
| [绕过 CDN 边缘缓存地域隔离的定向投毒：CloudFront 用公共 DNS 地理查询找区域 IP、Cloudflare 用官方 IP 列表 + /cdn-cgi/trace 扫出各 colo，再经 curl --resolve / Burp Host 覆盖直连指定边缘节点逐个投毒](web-generic-cache-poisoning-cdn-edge-ip-enumeration-targeted-edge-poisoning.md) | verified | medium | 2026-12-21 |
| [绕过“X-Forwarded-Host 入缓存键”的缓存投毒防御：缓存键只取每个请求头第一个实例，且头值等于 Host 时不入键——发两条 X-Forwarded-Host（首条=Host 无害、次条带 payload），后端逗号拼接两头反射出攻击者 URL 而缓存键仍是 https://waf.party/](web-generic-cache-poisoning-duplicate-xfh-first-instance-cache-key-bypass.md) | verified | medium | 2026-12-20 |
| [缓存代理按未解码路径前缀（Nuster path_beg /img/）+ 后端解码 %2f：/img/..%2faccount/attacker/ 把 self-XSS 响应缓存给所有用户](web-generic-cache-poisoning-nuster-path-beg-percent2f-self-xss.md) | verified | medium | 2026-12-17 |
| [请求走私缓存投毒劫持 CDN JS 后的 CSP/SOP 绕过：登录页 CSP 拦截→无 CSP 的动态 iframe 加载毒 JS→跳同源无 CSP 页使 iframe 与父页同源，窃取登录明文密码](web-generic-cache-poisoning-smuggling-js-hijack-csp-iframe-password-theft.md) | verified | high | 2026-12-15 |
| [请求走私缓存投毒：把带攻击者 Host 的 301 藏进后端请求，前端按下一请求 URL 缓存重定向，静态 JS 请求被导向利用服务器](web-generic-cache-poisoning-smuggling-redirect-static-asset.md) | verified | high | 2026-11-12 |
| [请求走私缓存欺骗：走私 GET /my-account 让后端以受害会话渲染私有页，前端却按受害者请求的静态 URL 缓存，攻击者再从缓存取 API Key](web-generic-cache-poisoning-smuggling-private-response-deception.md) | verified | high | 2026-11-12 |
| [隐蔽路由投毒：X-Forwarded-Host 触发 Ghost 自定义域 302 把目标页重定向到攻击者自建博客，被缓存后劫持页面资源；HTTPS 下的混合内容限制用 HSTS 缓存或再发 302 到 HTTPS 的 Edge 绕过解决](web-generic-cache-poisoning-hidden-route-xfh-ghost-custom-domain-302-mixed-content-bypass.md) | verified | medium | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
