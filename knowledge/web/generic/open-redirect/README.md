# 开放重定向

## 这层是什么

重定向绕过与 OAuth/SSO 组合利用。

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
| [$_SERVER['PHP_SELF'] 取 basename 拼 Location：PATH_INFO 注入 http:%252f%252f 经 urldecode 与浏览器解码跳转外域](web-generic-open-redirect-php-self-path-info-double-decode.md) | verified | high | 2026-12-13 |
| [Activiti 工作流表单 formKey 未校验：上传 BPMN 控制 formKey 触发 sendRedirect 开放重定向](web-generic-open-redirect-activiti-formkey-sendredirect.md) | verified | high | 2026-11-06 |
| [CVE-2017-7233 Django is_safe_url() 跳转校验绕过：urlparse 对「非 http scheme + 纯数字 path」不拆出 scheme/netloc（两者为空即通过校验）→ 配合 https:十进制 IP（https:1029415385）经 HttpResponseRedirect 302 跳到任意外域/IP，admin 登录/登出的 next 参数同样受影响](web-generic-open-redirect-django-is-safe-url-urlparse-numeric-ip-bypass.md) | verified | high | 2026-12-22 |
| [CVE-2017-7234 Django views.static.serve() 反斜杠归一化开放重定向：path 中 %5C%5C 经 unquote 得两个反斜杠，再经 normpath/lstrip/split 与 os.path.join(...).replace 把反斜杠换成正斜杠得到 //host，path != newpath 触发 HttpResponseRedirect 输出协议相对 Location 跳到外域](web-generic-open-redirect-django-static-serve-backslash-double-slash-redirect.md) | verified | high | 2026-12-22 |
| [Django CommonMiddleware 的 APPEND_SLASH 补斜杠 301 跳转未转义双斜线：请求 //attacker.com 得到 Location: //attacker.com/，浏览器按协议相对 URL 跳到外域（CVE-2018-14574）](web-generic-open-redirect-django-append-slash-double-slash-open-redirect.md) | verified | high | 2026-12-19 |
| [Drupal destination 参数开放重定向的反斜杠 URL 解析绕过：destination=https://evil\@victim/ 让 Drupal 认为仍访问 victim 域，浏览器把反斜杠归一化为斜杠后落到 evil 域](web-generic-cache-poisoning-drupal-destination-open-redirect-backslash-url-parser-bypass.md) | verified | high | 2026-12-21 |
| [Electron 桌面壳无地址栏 + 窗口跟随 3xx：借站内开放重定向把主窗口导航到外部域，渲染仿冒 SSO 登录页钓鱼（浏览器版因地址栏可见不受影响）](web-generic-open-redirect-electron-shell-no-addressbar-302-inapp-phishing.md) | verified | high | 2026-12-20 |
| [Google DoubleClick adurl 开放重定向：钓鱼 PDF 内嵌广告点击链接把受害者导向恶意 MSI 站点](web-generic-open-redirect-doubleclick-adurl-pdf-phishing.md) | verified | high | 2026-11-11 |
| [Python http.server SimpleHTTPRequestHandler 目录补斜杠 301 未转义双斜线：请求 //attacker.com/%2f.. 经 translate_path 落到现有目录，Location 以 //attacker.com/ 开头被浏览器按协议相对 URL 跳到外域；web.py 静态文件处理同样受影响](web-generic-open-redirect-python-httpserver-simplehttprequesthandler-double-slash.md) | verified | high | 2026-12-21 |
| [Shiro 未登录重定向的 Location 取 Host 头：任意 Host 注入导致开放重定向与会话 ID 泄露](web-generic-open-redirect-shiro-login-redirect-host-header.md) | draft | high | 2026-11-05 |
| [WebOb <1.8.11 开放重定向：前导空白 + 协议相对 URL 绕过校验（CVE-2026-54770）](web-generic-open-redirect-webob-whitespace-urljoin-mismatch.md) | verified | high | 2026-11-05 |
| [WordPress begin lts 主题 go.php 开放重定向：/wp-content/themes/begin lts/inc/go.php?url= 直接 302 到任意外站](web-generic-open-redirect-wordpress-begin-theme-go-php.md) | verified | medium | 2026-11-09 |
| [分享/二维码生成接口的开放重定向：篡改 url/targeturl 参数让扫码者跳转钓鱼站（附跳转参数与业务位置清单）](web-generic-open-redirect-qrcode-share-url-param.md) | verified | high | 2026-11-08 |
| [分享链接递归 302 校验的客户端跳转绕过：白名单站反射型 XSS 注入 JS 跳转，校验器停在 200 页而浏览器落到恶意站](web-generic-open-redirect-share-link-recursive-302-check-client-side-bypass.md) | verified | medium | 2026-12-14 |
| [可信域多级跳转链末端 JS 参数注入：借大厂域名接力在可信站执行任意脚本投放钓鱼](web-generic-open-redirect-trusted-chain-terminal-js-injection-phishing.md) | verified | medium | 2026-12-14 |
| [客户端开放重定向：location.hash 去 # 后与 'http://' 直接拼接赋给 window.location 未校验域，构造 #www.attacker/phishing-page 即让真实站点跳转钓鱼站](web-generic-open-redirect-hash-concat-window-location.md) | verified | high | 2026-12-20 |
| [客户端重定向载体：meta http-equiv=refresh 与 SVG onload 的 window.location 跳转](web-generic-open-redirect-meta-refresh-svg-onload-vectors.md) | verified | high | 2026-11-09 |
| [幕布 /client_redirect 的 next 任意 URL 跳转：next 可填第三方链接，token 正确与否无关且删除也跳转，302 Location 直跳外站](web-generic-open-redirect-client-redirect-next-token-optional.md) | verified | high | 2026-12-16 |
| [开放重定向 + 任意文件上传链：在白名单文件域上传自动跳转 HTML，借可信域中转绕过跳转白名单](web-generic-open-redirect-upload-html-whitelisted-domain-chain.md) | verified | medium | 2026-11-09 |
| [开放重定向白名单子串缺陷：校验只判断“包含 victim.com”，注册 testvictim.com 类形似域即可通过](web-generic-open-redirect-whitelist-substring-lookalike-domain.md) | verified | high | 2026-11-09 |
| [开放重定向的 URL 解析歧义绕过：@、反斜杠/斜杠、问号/井号、协议省略与编码分隔符让白名单与浏览器各看各的](web-generic-open-redirect-url-parser-confusion-bypass.md) | verified | high | 2026-11-09 |
| [开放重定向的嵌套参数与可信站 302 接力：改最内层 url 或借白名单内站点的跳转，绕过只允许可信域的校验](web-generic-open-redirect-nested-trusted-chain-bypass.md) | verified | high | 2026-11-09 |
| [微信安全中心 readtemplate 模板的 url 参数开放重定向：高信任域跳转配合滑块验证，可用于钓鱼](web-generic-open-redirect-wechat-security-readtemplate-url.md) | verified | medium | 2026-11-09 |
| [登录后跳转参数未校验（如 my_results_redirect）：302 把一次性 JWT 随 Location 带到任意外域，秒级换取永久令牌并改邮箱接管账户](web-generic-open-redirect-login-redirect-param-jwt-token-leak-ato.md) | verified | high | 2026-12-18 |
| [被交互触发的开放重定向测试盲点：登录按钮点击后才跳转、POST 图片地址预览/审核点开触发](web-generic-open-redirect-interaction-triggered-and-post-param.md) | verified | medium | 2026-11-09 |
| [请求走私把服务端 301 塞给受害者请求：Location 相对路径注入查询串，激活需要参数出现在 URL 的 DOM 型开放重定向](web-generic-open-redirect-smuggling-301-query-injection-dom-redirect.md) | verified | high | 2026-12-15 |
| [请求走私触发 Host 头重定向：走私 GET 携带攻击者 Host，使下一受害请求收到 301 跳转](web-generic-open-redirect-smuggled-host-header-301.md) | verified | medium | 2026-11-12 |
| [过滤 <> 但漏转义某处属性双引号：在已有 <meta name="..." content="..."> 的 content 里闭合引号并追加 http-equiv="refresh"，无尖括号借壳构造 meta 跳转](web-generic-open-redirect-meta-content-quote-breakout-http-equiv-refresh.md) | verified | medium | 2026-12-16 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
