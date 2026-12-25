# CSRF

## 这层是什么

CSRF 与 SameSite、Token 绕过。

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
| [Ampache <=3.9.1 localplay.php 添加实例无 CSRF Token + name 字段存储型 XSS 组合：自动提交表单注入脚本，在管理员会话内经 iframe 调 users.php 新建管理员（CVE-2019-12386）](web-generic-csrf-ampache-localplay-no-token-name-stored-xss-admin-create.md) | verified | medium | 2026-12-14 |
| [ASP.NET WebForms 后台添加用户页无 CSRF Token：跨站表单带 __EVENTTARGET/__VIEWSTATE/__VIEWSTATEGENERATOR 回发触发 add_Click，借管理员会话添加账号](web-generic-csrf-aspnet-webforms-admin-user-add-no-token.md) | verified | medium | 2026-12-21 |
| [BageCMS 3.1.0 后台添加管理员接口无 CSRF Token，诱导已登录管理员访问恶意页即可写入超级管理员](web-generic-csrf-bagecms-admin-create-no-token-add-super-admin.md) | verified | high | 2026-11-17 |
| [Burp Suite Generate CSRF PoC 生成 WordPress 添加用户表单：改 user_login/email 防重名，经 http://burp/show 页面在管理员会话提交新增订阅者](web-generic-csrf-wordpress-user-new-burp-csrf-poc-generator-form.md) | verified | medium | 2026-12-22 |
| [CORS 白名单（Access-Control-Allow-Origin: <某域名>）不是 CSRF 防护：跨域简单请求（GET/表单 POST）不触发预检照样送达并被服务端处理，CORS 只挡脚本读响应](web-generic-csrf-cors-acao-not-csrf-defense-simple-request-executed.md) | verified | high | 2026-12-22 |
| [CSP 严格策略下 <link rel=prefetch> 预取请求仍会发出：Chrome 不拦、Firefox 拦，静态注入预取链接对站内 GET 敏感端点做 CSRF](web-generic-csrf-csp-link-prefetch-get-csrf.md) | verified | medium | 2026-12-22 |
| [CSRF + RPO + CSS 选择器侧信道窃取管理员 Token 与 Flag](web-generic-csrf-rpo-css-selector-side-channel.md) | verified | high | 2026-11-04 |
| [CSRF Token 仅在参数存在时校验：整体删除 csrf 参数即可绕过](web-generic-csrf-token-validation-presence-remove-parameter.md) | verified | high | 2026-11-12 |
| [CSRF Token 只在 POST 校验：切换 GET 方法绕过并借顶级导航完成 CSRF](web-generic-csrf-token-validation-request-method-get-bypass.md) | verified | high | 2026-11-12 |
| [CSRF Token 未绑定会话：用攻击者账户的合法 Token 为受害者构造 CSRF](web-generic-csrf-token-not-bound-to-session-cross-account-reuse.md) | verified | high | 2026-11-12 |
| [CSRF Token 绑定非会话 Cookie / 双重提交：借 Set-Cookie 注入写入攻击者 Cookie 后提交匹配 Token](web-generic-csrf-token-non-session-cookie-set-cookie-injection.md) | verified | high | 2026-11-12 |
| [CSRF Token 被同源 XSS 读取绕过：iframe 取 token 后自动提交改密表单](web-generic-csrf-xss-same-origin-token-iframe-bypass.md) | verified | high | 2026-11-20 |
| [CSRF 保护绕过：同源 dialog 端点按 url 参数代发 POST 并自动附上 CSRF 令牌 fb_dtsg，一条链接触发任意同域状态变更](web-generic-csrf-same-origin-dialog-url-csrf-token-autoadd.md) | verified | medium | 2026-12-17 |
| [CSRF 打本机 rclone RC API：config/create 的 sftp ssh / webdav bearer_token_command 执行命令，配合 sleep 时间盲注外带](web-generic-csrf-rclone-rc-config-create-command-exec.md) | verified | high | 2026-11-08 |
| [DedeCMS 5.7 SP1 后台文件式管理器无 CSRF Token：诱导已登录管理员访问恶意页，自动提交 fmdo=edit 在 uploads 目录写入 PHP WebShell](web-generic-csrf-dedecms-file-manager-write-webshell.md) | verified | high | 2026-11-17 |
| [HadSky CMS 后台文件管理器无 CSRF Token：自动提交 mkfile+save 表单在管理员浏览器写入 webshell](web-generic-csrf-hadsky-filesmanager-file-write-webshell.md) | verified | medium | 2026-11-16 |
| [HTML 注入下用 HTML5 form* 属性劫持既有表单：借用户点击外带 CSRF token 或覆盖表单值](web-generic-csrf-html-injection-form-attribute-hijack-token-exfil.md) | verified | medium | 2026-12-14 |
| [IceCMS 广场内容删除 CSRF（CVE-2023-42188）：无 CSRF Token 的跨站表单借管理员会话删帖](web-generic-csrf-icecms-square-delete-form.md) | verified | high | 2026-11-09 |
| [JSON 接口 CSRF：enctype=text/plain 表单直发 JSON 并利用 Referer 校验失效](web-generic-csrf-json-text-plain-form-enctype.md) | verified | high | 2026-11-05 |
| [jtbc 后台 /console/account/manage.php?type=action&action=add 添加管理员无 token/Referer 校验：CSRF 直接新增管理员账号](web-generic-csrf-jtbc-admin-manage-add-without-token.md) | verified | high | 2026-12-15 |
| [Nginx valid_referers 把 none 列为合法来源：请求不带 Referer 时 $invalid_referer 为空直接放行，meta referrer=no-referrer / HTTPS→HTTP 降级 / data: 请求都能让 Referer 校验形同虚设](web-generic-csrf-nginx-valid-referers-none-missing-referer-bypass.md) | verified | medium | 2026-12-20 |
| [Ninja Forms 降级导入 AJAX 仅校验权限不校验 nonce：CSRF 用恶意 .nff 覆盖已有表单，前后台均触发存储型 XSS](web-generic-csrf-ninja-forms-import-form-stored-xss.md) | verified | high | 2026-12-13 |
| [oasys OA 保存便签 /writep 无 CSRF Token：跨站表单借受害者会话写便签，结合便签存储型 XSS 可打管理员](web-generic-csrf-oasys-writep-notepaper-no-token.md) | verified | high | 2026-11-14 |
| [OFCMS 后台模板保存接口无 CSRF Token：跨站表单借管理员会话写 JSP 或模板到 Web 根](web-generic-csrf-ofcms-template-save-arbitrary-file-write.md) | verified | medium | 2026-11-15 |
| [PB-CMS v2.0 后台新增用户 /user/add 无 CSRF Token，跨站表单诱导已登录管理员即可添加账号](web-generic-csrf-pbcms-admin-user-add-no-token.md) | verified | high | 2026-12-10 |
| [PHP Server Monitor 3.3.1 删除用户/服务器/清空日志缺 CSRF Token 且接受 GET（CVE-2018-18921）](web-generic-csrf-phpservermon-331-delete-get-no-token-cve-2018-18921.md) | verified | high | 2026-12-19 |
| [phpBB ≤3.2.7 CVE-2019-13376：后台 URL 的 sid 经远程头像 Referer 泄露，BBCode 编辑在无 submit 时跳过 CSRF 校验，GET 参数植入恶意 BBCode 形成存储型 XSS](web-generic-csrf-phpbb-cve-2019-13376-sid-referer-bbcode-get-csrf-xss.md) | verified | high | 2026-11-22 |
| [PHPCMS v9 后台 public_ 前缀动作跳过 pc_hash 校验：plugin 模块 jsoncallback 反射型 XSS 窃取 token 后 CSRF 添加管理员](web-generic-csrf-phpcms-public-prefix-pchash-bypass-xss-csrf-admin-add.md) | verified | medium | 2026-12-22 |
| [phpMyAdmin 4.7.x PMASA-2017-9：sql.php 的 sql_query GET 参数无 CSRF 校验，诱导登录管理员访问即执行任意 SQL](web-generic-csrf-phpmyadmin-47x-sql-query-get-arbitrary-sql.md) | verified | high | 2026-12-14 |
| [phpMyWind 5.5 后台 goods_save.php / admin_save.php 无 CSRF 防护：Burp 生成自动提交表单借管理员会话写商品属性（attrid[]={${phpinfo()}}）→ 前台 goodsshow.php 触发存储型 eval getshell；同法可添加管理员](web-generic-csrf-phpmywind-goods-save-admin-save-no-token.md) | verified | medium | 2026-12-18 |
| [Python SimpleCookie 把 ] 当字段分隔符：借可控 Cookie 注入伪造 csrftoken 字段绕过 Django CSRF（CVE-2016-7401）](web-generic-csrf-django-simplecookie-bracket-csrf-token-injection-cve-2016-7401.md) | verified | medium | 2026-12-22 |
| [Referer 弱校验绕过：攻击者子域或 URL query 携带目标域名 + unsafe-url 策略](web-generic-csrf-referer-weak-validation-subdomain-query-unsafe-url.md) | verified | high | 2026-11-12 |
| [Referer 校验依赖请求头存在：用 meta referrer=no-referrer 丢弃 Referer 绕过](web-generic-csrf-referer-header-presence-meta-referrer.md) | verified | high | 2026-11-12 |
| [SameSite=Lax 绕过：Chrome 顶级 POST 前 120 秒豁免窗口（登录后立即投递）](web-generic-csrf-samesite-lax-120s-cookie-refresh-post-window.md) | verified | high | 2026-11-12 |
| [SameSite=Lax 绕过：顶级 GET 导航 + _method 方法重写执行状态变更](web-generic-csrf-samesite-lax-bypass-method-override.md) | verified | high | 2026-11-12 |
| [SameSite=Strict 绕过：兄弟子域同站 + 跨站 WebSocket 劫持（CSWSH）窃取会话数据](web-generic-csrf-samesite-strict-bypass-sibling-domain-cswsh.md) | verified | high | 2026-11-12 |
| [SameSite=Strict 绕过：用同站客户端重定向 gadget 制造站内第二跳](web-generic-csrf-samesite-strict-bypass-client-side-redirect.md) | verified | high | 2026-11-12 |
| [Spotify 本地控制服务（spotilocal.com→127.0.0.1）跨站调用：任意网页嵌入官方 embed 播放器 iframe 并绝对定位放大到 1000×1000 盖在假按钮上，诱导点击后播放器即带用户 OAuth token 向本机控制服务发“播放”指令](web-generic-csrf-spotify-spotilocal-local-control-embed-iframe-csrf.md) | verified | medium | 2026-12-18 |
| [Stock Management System 1.0 Users.php?f=save/delete 无 CSRF Token：管理员访问恶意页即被增删用户（CVE-2025-4282）](web-generic-csrf-sourcecodester-stock-users-save-delete.md) | verified | high | 2026-11-05 |
| [wangmarket 后台 CSRF 链：/agency/addAgencySave.do 创建代理账号 + /sites/updatePassword.do 改密不校验旧密码，诱导管理员访问即接管账号](web-generic-csrf-wangmarket-agency-create-password-change.md) | verified | high | 2026-12-12 |
| [WordPress Page Builder by SiteOrigin ≤2.10.15 实时编辑器未校验 nonce：CSRF 提交 live_editor_panels_data 渲染小工具内容执行 XSS，可接管管理员](web-generic-csrf-wordpress-siteorigin-live-editor-panels-data-csrf-xss.md) | verified | high | 2026-12-09 |
| [WordPress Real-Time Find and Replace 3.9 设置页无 nonce：CSRF 改写全局查找替换规则，向每个页面输出注入脚本形成全站存储型 XSS](web-generic-csrf-wordpress-rtfr-global-replace-stored-xss.md) | verified | high | 2026-12-13 |
| [WordPress 评论 CSRF（无 nonce + kses 降级）配合 wp_rel_nofollow_callback 属性重拼接：未认证诱导管理员创建存储型 XSS 评论](web-generic-csrf-wordpress-comment-csrf-rel-nofollow-attribute-concat-xss.md) | verified | high | 2026-12-14 |
| [wuzhicms 后台「添加管理员」无 CSRF Token：诱导已登录管理员提交表单，把攻击者自注册的前台账号提为管理员](web-generic-csrf-wuzhicms-admin-power-add-frontend-account.md) | verified | medium | 2026-11-14 |
| [XiaoCms 后台无 CSRF/Referer 校验：跨站表单借管理员会话新增含 script 的文章或直接修改管理员密码（CVE-2018-19192）](web-generic-csrf-xiaocms-admin-no-referer-content-add-password-change.md) | verified | medium | 2026-12-18 |
| [XYHCMS v3.5 后台添加系统管理员 addUser 无 CSRF Token：跨站表单诱导已登录管理员访问即可创建带职位权限的新管理员](web-generic-csrf-xyhcms-auth-adduser-no-token-admin-create.md) | verified | high | 2026-12-17 |
| [Zabbix CVE-2021-27927：authentication.update 关闭 SID 校验且 GET 参数等价 POST，CSRF 把认证改为攻击者 LDAP 后以 Admin 登录接管后台，再借 Scripts 执行命令](web-csrf-zabbix-cve-2021-27927-authentication-update-ldap-admin-takeover-rce.md) | verified | high | 2026-11-17 |
| [ZrLog 2.1.11 后台 JSON API 全站无 CSRF 校验：text/plain 表单跨站改邮箱（可接管）与改文章内容](web-generic-csrf-zrlog-admin-json-api-text-plain-all-endpoints.md) | verified | high | 2026-11-07 |
| [ZZCMS 8.2 XSS+CSRF 组合 getshell：公司简介 content 经 stripfxg 反实体化成存储型 XSS，管理员浏览器内 XHR 先删 inc/stopsqlin.php 解全局过滤，再延时 3 秒 POST /admin/qqlogin_set.php?action=saveconfig（无 CSRF token）把 appid 写成 2<?php ...?> 落进 qq_connect2.0/API/comm/inc.php，访问即执行](web-generic-csrf-zzcms-stored-xss-qqlogin-config-write-getshell.md) | verified | high | 2026-12-21 |
| [ZZCMS 后台 /admin/adminadd.php?action=add 添加管理员表单无 CSRF Token：跨站自动提交表单（groupid/admins/passs/passs2）借管理员会话新增管理员](web-generic-csrf-zzcms-adminadd-add-admin-no-token.md) | verified | medium | 2026-12-20 |
| [Übersicht 本地 web 服务 /run/ 把 POST 请求体当 shell 命令：任意网页用 enctype=text/plain 表单跨域 POST 即可 RCE（命令写进 input 的 name 属性、末尾加 # 注释掉浏览器追加的 =nope）](web-generic-csrf-uebersicht-localhost-run-shell-command-text-plain-form.md) | verified | high | 2026-12-18 |
| [全站 htmlcallback JSONP 返回操作页 HTML 源码：正则提取隐藏 CSRF token 后自动提交表单绕过 Token 防护](web-generic-csrf-jsonp-htmlcallback-page-source-token-extract-bypass.md) | verified | medium | 2026-12-16 |
| [共享父域 cookie tossing + tornado 查询参数 CSRF token：伪造 _xsrf 后跨站 POST 安装扩展接管云 Notebook](web-generic-csrf-shared-parent-domain-cookie-tossing-tornado-query-xsrf.md) | verified | medium | 2026-12-13 |
| [后台友链跳转 URL 携带当前会话 CSRF token：前台申请友链把攻击者收集页送进后台，管理员点击即泄露 token（登录期内长期有效），再用它构造 CSRF 表单提交添加管理员接口](web-generic-csrf-token-url-leak-admin-link-click-add-admin.md) | verified | medium | 2026-12-22 |
| [存储型 XSS + XSS 平台 JS XHR 自动触发 CSRF：WordPress 评论注入 script，管理员查看时同源 XMLHttpRequest POST user-new.php 添加订阅者](web-generic-csrf-xss-platform-xhr-wordpress-comment-add-user.md) | verified | medium | 2026-12-22 |
| [学生管理系统后台增删改为无 Token 的 GET 请求：Burp 生成 CSRF PoC 诱导管理员添加教师](web-generic-csrf-student-manage-admin-get-addteacher.md) | verified | high | 2026-12-11 |
| [客户端 CSRF——让页面 JS 用攻击者可控输入（URL fragment/postMessage/referrer 等）自行发出带 token 的状态变更请求](web-generic-csrf-client-side-js-input-forge-request.md) | verified | medium | 2026-11-16 |
| [建站 CMS 后台用户编辑/新增管理员接口无 CSRF Token 也不校验 Referer：跨站隐藏表单（mod_user.php?file=edit&act=update&tid=99）改任意用户邮箱/密码/状态](web-generic-csrf-cms-admin-user-update-no-token.md) | verified | medium | 2026-12-21 |
| [某 CMS 伪 XSS（前台留言存储型 HTML 注入、后台列表原样渲染）作 CSRF 载体：<img> 指向 302 跳转脚本把已登录管理员带进带 sessionid 的后台 URL 完成会话固定，接管后台后模板编辑 getshell](web-generic-csrf-cms-pseudo-xss-guestbook-img-sessionid-fixation-admin.md) | verified | medium | 2026-12-21 |
| [某 CMS 后台 CSRF 组合链：上传白名单配置追加 php 尾随空格绕过 php 等值过滤（Windows 落盘去空格），再以 JS 手工 multipart XHR 上传 php.php 写 WebShell](web-generic-csrf-cms-upload-config-php-trailing-space-xhr-multipart-webshell.md) | verified | medium | 2026-12-22 |
| [某 CMS 后台在线 SQL 执行接口不限定请求方法（未初始化变量接收参数）：POST 改 GET 后用 img 标签 CSRF 诱导管理员执行 INTO OUTFILE 写 WebShell](web-generic-csrf-cms-admin-sql-console-method-agnostic-get-outfile-webshell.md) | verified | medium | 2026-12-22 |
| [某 WordPress 登录安全插件管理页删除 IP 黑/白名单缺 nonce 校验：admin.php 的 GET 参数 bdelid/delid 直接 unset + update_option 写回，跨站 GET 表单即可借管理员会话删除封禁 IP（CVE-2017-12651）](web-generic-csrf-wordpress-login-plugin-blacklist-delete-no-nonce.md) | verified | medium | 2026-12-22 |
| [某云 PC 客户端本地 HTTP 接口（127.0.0.1:28080）JSONP 跨站调用：恶意网页用 GET /connector/json?data=base64(JSON) 驱动客户端调用 WinSCP，经参数注入 /command 下载木马到本地](web-generic-csrf-cloud-pc-client-localhost-jsonp-winscp-command-injection.md) | verified | medium | 2026-12-22 |
| [某电商系统后台商品视频 retrieveImage 接口无 CSRF 防护：remote_image 抓取的远程文件先保存后校验（失败不删除），诱导管理员访问即可把 .htaccess 与 .hcmd.php 写入 media/tmp 目录 getshell](web-generic-csrf-ecommerce-admin-remote-image-fetch-upload-htaccess-webshell.md) | verified | medium | 2026-12-22 |
| [状态变更接口无 CSRF Token：跨站自动提交表单以受害者身份添加/删除数据](web-generic-csrf-missing-token-state-changing-endpoint.md) | verified | high | 2026-11-05 |
| [登录 CSRF：GET 登录端点凭未使用的登录 token 直接登录且不校验 Referer，攻击者用自己 token 的链接把受害者登进攻击者账号](web-generic-csrf-login-token-get-url-referer-unchecked-iframe.md) | verified | high | 2026-12-19 |
| [老款家用路由器 DNS 设置页 CSRF + 默认口令：恶意页面重放改 DNS 请求，猜中 192.168.1.1 与 admin/admin（或受害者已登录后台）即把 DNS 改成攻击者地址](web-generic-csrf-router-dns-setting-csrf-default-credentials-hijack.md) | verified | medium | 2026-12-22 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
