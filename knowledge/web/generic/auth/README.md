# 认证与会话

## 这层是什么

Cookie/Session、身份伪造、认证绕过、会话固定与权限校验缺陷。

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

- [Cookie 与会话](cookie/README.md) —— Cookie 解析、身份伪造、会话固定与签名缺失。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [.NET HandleBase 硬编码 token 直接返回 admin：继承该基类的任意 Handler 未授权访问](web-generic-auth-hardcoded-token-handlebase-admin-bypass.md) | verified | high | 2026-11-05 |
| [.NET Handler/WebMethod 在鉴权前用 useraccount 调 SetAuthCookie：伪造 admin 身份进入后台](web-generic-auth-dotnet-setauthcookie-before-check-useraccount.md) | verified | high | 2026-11-05 |
| [.NET MVC ServiceStack UserController.UpdateUser 缺 [Permissions] 权限校验：普通用户越权修改 id=1 管理员邮箱 → 找回密码重置 → 管理员接管](web-generic-auth-dotnet-updateuser-missing-permissions-email-reset-admin-takeover.md) | verified | high | 2026-12-17 |
| [.NET MVC 身份解析只认 OpenApi 路由前缀与参数名存在、Security Filter 又只挂在 OpenApi 基类：/api/OpenApi/其他控制器/方法 免 token 取得管理员身份](web-generic-auth-dotnet-openapi-prefix-admin-identity-filter-missing.md) | verified | high | 2026-12-13 |
| [.NET OA 全局鉴权绕过：ExtensionlessUrlHandler 让 .aspx/ 附加路径仍命中页面，EndsWith(".aspx") 检查被后缀跳过](web-generic-auth-dotnet-extensionlessurlhandler-aspx-endswith-bypass.md) | verified | high | 2026-11-09 |
| [.NET 学习系统 Authorization 伪造：泄露的 CheckUID + Web.config 默认 DES 密钥构造 Acc_Pw 接管超管](web-generic-auth-dotnet-des-checkcode-authorization-forgery.md) | verified | high | 2026-11-07 |
| [.NET 登录接口硬编码口令调用认证 BLL：忽略 userPass，已知用户名即可换取会话 Cookie（LLogin）](web-generic-auth-dotnet-login-hardcoded-password-any-user.md) | verified | high | 2026-11-10 |
| [1Panel Agent mTLS 只验 CN 不验签发者：自签名证书伪造 panel_client 打通终端 WebSocket RCE](web-generic-auth-1panel-mtls-cn-cert-forgery-rce.md) | verified | high | 2026-11-05 |
| [2FA 中间件放行未完成 2FA 的会话：带 cookie_test 触发 createSessionToken 后，needsSecondFactor 见 session token 不在 login_token_2fa 名单即当已通过](web-generic-auth-2fa-middleware-session-token-not-in-2fa-list-cookie-test.md) | verified | high | 2026-12-25 |
| [2FA 安全问题校验只比数量且按 key 存在性跳过：增删参数即绕过](web-generic-auth-2fa-answer-count-key-presence-bypass.md) | verified | high | 2026-11-05 |
| [2FA 绕过：验证接口 username 参数篡改与 4 位验证码爆破](web-generic-auth-2fa-user-parameter-tampering-code-bruteforce.md) | verified | high | 2026-11-05 |
| [2FA 验证码爆破绕过“错误即注销”：Burp 宏自动重登与重发码，单线程跑 0000-9999](web-generic-auth-2fa-code-bruteforce-macro-relogin-session-rule.md) | verified | high | 2026-11-12 |
| [4 位短信验证码无尝试次数限制：爆破验证码注册任意手机号账号](web-generic-auth-sms-4digit-code-bruteforce-arbitrary-registration.md) | verified | high | 2026-11-08 |
| [403/401 接口字典化绕过：静态资源后缀、分号与编码路径穿越](web-generic-auth-403-resource-suffix-path-dictionary-bypass.md) | verified | medium | 2026-11-06 |
| [admin 万能密码 Skip：抓包看到 pass=skip 参数暴露后门凭据，用户 admin + 密码 Skip 直接登录后台且同产品多实例通用](web-generic-auth-admin-backdoor-password-skip.md) | verified | medium | 2026-11-16 |
| [admintwo 用户中心三段链：/user/home 未授权按 id 遍历拿 email → /user/updateSet 以 email 为键水平越权修改 → 更新后按 email 重查覆盖 session 实现任意用户登录](web-generic-auth-admintwo-email-idor-session-rebind-any-user-login.md) | verified | medium | 2026-12-10 |
| [AI 推理服务 /debug 调试接口未鉴权：泄露 K8s API 地址、内网网关与数据库连接串](web-generic-auth-ai-api-debug-env-disclosure.md) | verified | low | 2026-11-06 |
| [AJ-Captcha 滑块 blockPuzzle 自动化绕过：getPuzzle 下发 secretKey 加密 pointJson 与 captchaVerification，打码平台解滑块后批量发送短信](web-generic-auth-aj-captcha-blockpuzzle-secretkey-automation-bypass-sms-bomb.md) | verified | high | 2026-11-14 |
| [AMF 业务接口泄露密文密码可重放登录：getUserById 返回全字段 password，login 直接接受该密文接管管理员](web-generic-auth-amf-getuserbyid-ciphertext-replay-login.md) | verified | high | 2026-11-20 |
| [Ampache <=3.9.1 重置密码生成 6 位双字符集随机串且无盐 SHA-256 存库：先重置 admin 密码再经 SQL 注入 dump 哈希，hashcat 掩码秒级还原接管](web-generic-auth-ampache-reset-generated-password-mask-crack.md) | verified | medium | 2026-12-14 |
| [Apache mod_jk 分号路径解析差异绕过 httpd 的 JkMount/Location 访问控制（CVE-2018-11759）：/jkstatus; 未授权进入 jkstatus，读拓扑或改 AJP worker 劫持流量](web-generic-auth-apache-modjk-semicolon-jkstatus-access-control-bypass.md) | verified | high | 2026-12-18 |
| [API 签名校验仅覆盖部分 HTTP 方法且无时效：换方法或重放旧签名绕过](web-generic-auth-api-signature-method-scope-replay-bypass.md) | verified | medium | 2026-11-06 |
| [API 签名校验存在性三路对照检测](web-generic-auth-api-signature-validation-differential-test.md) | verified | high | 2026-11-04 |
| [API 网关 hmac-auth 的 consumer AK/SK 泄露：本地重算 HMAC-SHA256 签名绕过网关鉴权并横向访问同网关全部后端](web-generic-auth-gateway-hmac-consumer-key-forge-lateral.md) | verified | high | 2026-12-13 |
| [App 人脸登录绕过：丢弃活体检测请求让客户端误判通过，再将认证请求中 image_best 等人脸字段置空提交完成登录](web-generic-auth-face-liveness-drop-request-empty-payload.md) | verified | medium | 2026-11-21 |
| [App 登录响应下发 cookie_key(_meta_key) 与 token：用受害者 meta-key 调 mobile.php 换到其 token，再替换登录响应中的 _meta_key/token 接管 App 账户](web-generic-auth-meta-key-token-swap-login-response-account-takeover.md) | verified | medium | 2026-12-20 |
| [App 登录流程绑定 IMEI 步骤只信响应码：把短信验证码校验的 resultCode 1001 改为 1000 跳过验证进入下一环节](web-generic-auth-login-resultcode-response-tamper-imei-binding.md) | verified | medium | 2026-11-21 |
| [APP 硬编码签名密钥复刻后篡改金币/转账 amt 正负号：支出参数改正数刷余额](web-generic-auth-app-hardcoded-sign-amount-sign-flip-coin.md) | verified | high | 2026-12-14 |
| [Array Networks Motion Pro SSL VPN 会话盗用：an_vpn.js 跨站引入泄露 _AN_sessionid，/prx/000/http 反向代理让任意页面以 VPN 同源读取非 HttpOnly cookie](web-generic-auth-array-motionpro-sslvpn-js-sessionid-prx-same-origin.md) | verified | medium | 2026-12-13 |
| [ASP.NET 数字校园登录响应 XML Goodo Return=False 改为 True：前端信任登录结果，任意账号进入管理平台多个 Face 入口](web-generic-auth-aspnet-goodo-xml-response-tamper-login.md) | verified | medium | 2026-11-17 |
| [ASP.NET 登录验证码参考值随 Cookie 下发：删除 Cookie 与验证码字段后校验分支被跳过](web-generic-auth-captcha-cookie-missing-skip.md) | verified | low | 2026-12-14 |
| [AstrBot 仪表盘默认/弱口令登录后台并泄露宿主机管理员凭据，复用口令 Pass-the-Hash 横向](web-generic-auth-astrbot-dashboard-weak-password.md) | verified | medium | 2026-11-05 |
| [AVideo LoginWordPress 插件外部认证同名选号：WordPress 应用密码通过 /users/me 后按请求里的 WPuser 字符串 find() 本地同名账号并 login(true) 免站内密码，直接接管含 admin 的任意账号（CVE-2026-145051）](web-generic-auth-avideo-loginwordpress-same-username-sso-account-takeover.md) | verified | high | 2026-12-25 |
| [Azuriom 服务器管理路由缺权限中间件：低权管理员签发 AzLink Token 接管任意非管理员账号](web-generic-auth-azuriom-servers-route-missing-gate-token-account-takeover.md) | verified | high | 2026-11-05 |
| [beescms includes/init.php extract($_POST) 覆盖 $_SESSION：POST 伪造 login_in/admin/login_time 绕过后台登录](web-generic-auth-beescms-extract-post-session-overwrite.md) | verified | high | 2026-11-15 |
| [BossCMS admin::init 未登录仅 header 跳转不 exit/die：请求继续执行后台方法，未授权添加管理员/删文件/上传](web-generic-auth-bosscms-admin-init-header-no-exit.md) | verified | high | 2026-11-13 |
| [Burp Match and Replace 替换登录响应体：把「username or password error」换成带盗取 sessionKey 的 success JSON，任意账密登录即成为管理员](web-generic-auth-login-response-replace-stolen-sessionkey-admin.md) | verified | medium | 2026-12-17 |
| [CAS login service 参数未校验：302 把 ST ticket 带到任意外域，换 access_token 接管账号](web-generic-auth-cas-service-open-redirect-ticket-theft-ato.md) | verified | high | 2026-11-07 |
| [CAS 登录前端 AES-CBC 加密逆向与自动化登录参数构造](web-generic-auth-cas-aes-cbc-login-encryption-reverse.md) | verified | medium | 2026-11-04 |
| [CCFlow/CCBPM ProcessRequest 反射网关：缺 Token 即跳过鉴权，未授权调用任意无参公共方法](web-generic-auth-ccflow-processrequest-reflection-token-bypass.md) | verified | high | 2026-11-05 |
| [CGI 登录分支仅凭 action=login&auth=1 直接创建 session](web-generic-auth-cgi-login-auth-param-session-bypass.md) | verified | high | 2026-11-05 |
| [Chartbrew 遗留 dashboard 路由只校验同团队角色不校验项目成员：同团队低权用户越权读取任意项目仪表盘并泄露原始 report password（CVE-2026-40603）](web-generic-auth-chartbrew-legacy-dashboard-team-role-idor-password-leak.md) | verified | high | 2026-11-06 |
| [Chrome 自动填充信息泄露：off-screen（margin-left 负值 / height:0）隐藏 input + 语义化 autocomplete 标记，诱导自动填充后 JS 读取姓名/地址/信用卡等已保存数据](web-generic-auth-autofill-offscreen-hidden-input-leak.md) | verified | medium | 2026-12-22 |
| [CMS 重装漏洞的四种安装锁判断缺陷与利用：不判锁 / header 未 exit / 只判 step1 / 开头 exit 需删改锁文件（5isns 案例）](web-generic-auth-cms-reinstall-install-lock-check-patterns.md) | verified | medium | 2026-12-15 |
| [COALESCE 默认值提权：keepRole/keepLane=false 写入 NULL，guest 被当作 maintainer+release](web-generic-auth-coalesce-null-default-privilege-escalation.md) | verified | high | 2026-11-06 |
| [Connection 头声明 X-User 为逐跳头：Go 代理剥除鉴权头，后端默认 uid=0 接管](web-generic-auth-connection-hop-by-hop-header-strip-default-uid.md) | verified | high | 2026-11-07 |
| [Contact Form 7 本地文件附件设为 ../wp-config.php 并投递到攻击者邮箱：借任意 post_type 创建读 wp-config.php](web-generic-auth-contact-form-7-local-file-attachment-wp-config-mail-read.md) | verified | medium | 2026-12-19 |
| [ControllerFilter5 excludePage 前缀通配白名单 + ../ 归一化差异绕过 Java 鉴权](web-generic-auth-fe-controllerfilter5-excludepage-prefix-bypass.md) | verified | medium | 2026-11-05 |
| [CookieShop 后台订单删除接口缺失鉴权：普通用户会话可直接删任意订单](cookieshop-admin-order-delete-missing-authz.md) | verified | high | 2026-11-08 |
| [cPanel/WHM Basic 认证密码 CRLF 注入会话文件：预认证直接提升为 root WHM（CVE-2026-41940）](web-generic-auth-cpanel-whm-basic-crlf-session-poison-auth-bypass.md) | verified | high | 2026-11-05 |
| [CrushFTP CVE-2025-2825：伪造 S3 Authorization Credential 头触发 anyPass 只校验用户名，登录绕过接管管理员](web-generic-auth-crushftp-cve-2025-2825-s3-credential-header-bypass.md) | verified | high | 2026-12-10 |
| [CVE-2023-27482 Home Assistant Supervisor 未授权访问：双重 URL 编码 .%252e 绕过 NO_AUTH 正则与安全过滤，经 /api/hassio 代理穿越到 Supervisor API 安装配置 SSH addon 获 root](web-generic-auth-home-assistant-hassio-double-encoded-path-noauth-bypass-rce.md) | verified | high | 2026-11-14 |
| [CXF SOAP 接口鉴权链逐层绕过：过滤器白名单免 session 进 auth，时间戳 token 可本地自签，loginForm 仅凭公开可查税号无密码放行](web-generic-auth-soap-webservice-whitelist-selfforged-token-taxcode-login-bypass.md) | verified | medium | 2026-12-21 |
| [DedeCMS 5.7 SP2 前台组合接管管理员：DedeUserID 伪造登录会员管理员 + 密保重置，再经会员中心改 dede_admin 口令](web-generic-auth-dedecms-frontend-cookie-reset-admin-password-chain.md) | verified | medium | 2026-11-20 |
| [DedeCMS 会员找回密码：未设密保时 safequestion=00 经 PHP 松散比较绕过，拿到临时密码改密链接重置任意账号](web-generic-auth-dedecms-resetpassword-safequestion-weak-compare.md) | verified | high | 2026-11-17 |
| [DeepAudit 内置 demo@example.com/demo123 默认超级管理员账号](web-generic-auth-deepaudit-default-demo-superuser-credentials.md) | verified | medium | 2026-11-06 |
| [DeepAudit 用户列表接口只校验登录不校验角色：普通用户拉取全量账号邮箱/手机号](web-generic-auth-deepaudit-user-list-missing-role-check-pii-leak.md) | verified | high | 2026-11-06 |
| [Directus Webhook Flow 匿名触发 item-create：permissions=$full 以系统身份写库](web-generic-auth-directus-anonymous-flow-item-create.md) | verified | high | 2026-11-05 |
| [Discuz 安全提问答案哈希只取 substr(md5($answer.md5($qid)),16,8) 的 8 位十六进制：大字典离线碰撞出任意等价答案，绕过提示问题登录后台](web-generic-auth-discuz-security-question-md5-truncated-8hex-dictionary-collision.md) | verified | high | 2026-12-21 |
| [Drupal 8.7.4 Workspaces 模块 bypassAccessResult() 用 orIf 合并访问结果：匿名用户未登录即可新增/修改/删除文章（CVE-2019-6342）](web-generic-auth-drupal-workspaces-orif-access-bypass.md) | verified | high | 2026-12-15 |
| [DuomiCMS X2.0 common.php 遍历 $$_request 变量覆盖：构造 _SESSION[duomi_admin_*] 参数直接伪造管理员会话](web-generic-auth-duomicms-variable-override-session-forge.md) | verified | high | 2026-11-17 |
| [EAR（execution after redirection）黑盒检测：Scrapy 层级爬虫构建 Web URL 图谱 + Neo4j 最短路径判断未授权可达后台页](web-generic-auth-ear-graph-shortest-path-detection.md) | verified | medium | 2026-12-16 |
| [EIS 办公平台 UserInfo.asmx 匿名 WebMethod：未授权创建员工账号并写入 DES 口令](web-generic-auth-eis-userinfo-asmx-unauth-user-create.md) | verified | medium | 2026-11-05 |
| [ERP 登录逻辑缺陷：pwd.txt 不存在时不校验口令直接写入 session（code=3），前端按 JSON result 码放行后台，改包 result 即可进入管理界面](web-generic-auth-erp-login-uninit-pwd-file-session-result-code-trust.md) | verified | medium | 2026-12-10 |
| [F5 BIG-IP CVE-2020-5902 第二利用面：/hsqldb; 绕过认证 + 默认空口令 HSQLDB 经 ScriptTool.main 反序列化 RCE（Team-Ares PoC）](web-generic-auth-f5-bigip-cve-2020-5902-hsqldb-scripttool-deserialization.md) | verified | medium | 2026-11-22 |
| [F5 BIG-IP CVE-2020-5902：/tmui/login.jsp/..;/ 路径解析差异绕过认证，未授权文件读写与 tmsh 别名劫持执行命令](web-generic-auth-f5-bigip-cve-2020-5902-tmui-semicolon-path-bypass-tmsh-rce.md) | verified | medium | 2026-11-21 |
| [F5 BIG-IP CVE-2021-22986 iControl REST 双认证头绕过：空 X-F5-Auth-Token 让 Apache 跳过 PAM，Basic admin:空密码让 Jetty 只取用户名，组合后未授权执行 tmsh bash](web-generic-auth-f5-bigip-cve-2021-22986-double-header-bypass-bash-rce.md) | verified | high | 2026-11-15 |
| [Facebook 账号接管链：OAuth 隐式令牌回传 + add_contactpoint 免密添加邮箱 + 邮箱确认码 → 重置密码接管](web-generic-auth-facebook-add-contactpoint-email-oauth-token-ato.md) | verified | medium | 2026-12-17 |
| [FAKA 后台未授权添加管理员：/admin/index/info 的 intval(id)===intval(session(user.id)) 未登录退化为 0===0，_form 自动存库且 authorize 权限字段可自带](web-generic-auth-faka-index-info-unauth-user-add-authorize-admin.md) | verified | high | 2026-11-16 |
| [Fastify 畸形 URL 直调最后注册的 404 处理器，绕过封装前缀认证（CVE-2026-76169）](web-generic-auth-fastify-badurl-shared-404-handler-bypass.md) | verified | high | 2026-11-05 |
| [Fastly-Client-IP 请求头直写 REMOTE_ADDR：伪造 127.0.0.1 绕过仅本机访问的 PHP 脚本限制](web-generic-auth-fastly-client-ip-remote-addr-spoof.md) | verified | high | 2026-12-17 |
| [FE 系统 .ln 接口 SYS_LINK 加密串构造登录：url||过期时间||admin 无口令进后台](web-generic-auth-ln-sys-link-encrypted-string-login-bypass.md) | verified | medium | 2026-11-12 |
| [FE 系统 FeErpLoginServlet op=D 直接以 admin 登录：无口令获取管理员会话](web-generic-auth-fe-login-opd-admin-session.md) | verified | high | 2026-11-05 |
| [Flask 客户端 session 仅签名不加密：解码 Cookie 中存放的密保答案，三步回答后重置任意用户密码](web-generic-auth-flask-client-session-security-answer-leak.md) | verified | high | 2026-12-20 |
| [Flask 登录缺失字段 None==None 绕过 + 无签名 AES-CBC Cookie 位翻转提权](web-generic-auth-flask-none-equals-none-cbc-cookie-forgery.md) | verified | high | 2026-11-06 |
| [Flowise CVE-2025-58434 忘记密码接口响应回显 tempToken：仅凭邮箱重置任意账户密码接管](web-generic-auth-flowise-forgot-password-temp-token-response-leak.md) | verified | high | 2026-11-07 |
| [Gin/GORM API 信任请求体中的 user_id/id：登录用户水平越权修改他人资料、购物车与收货地址](web-generic-auth-gin-body-userid-bola-horizontal-idor.md) | verified | high | 2026-12-10 |
| [GitLab CVE-2022-1162：OmniAuth 注册账号硬编码默认密码 123qweQWE!@#000000000，用户名即可登录接管](web-generic-auth-gitlab-cve-2022-1162-omniauth-hardcoded-default-password-takeover.md) | verified | high | 2026-11-15 |
| [GitLab CVE-2023-7028：密码重置邮件发往多个地址导致任意用户接管](web-generic-auth-gitlab-cve-2023-7028-reset-email-array-takeover.md) | verified | high | 2026-11-12 |
| [GitLab 数据库备份泄露后复用 users.authentication_token 调 API：绕过密码 hash 破解直接以用户身份访问](web-generic-auth-gitlab-db-backup-authentication-token-api.md) | verified | medium | 2026-11-22 |
| [GitLab 项目导出序列化成员 User 对象泄露 authentication_token：普通用户把管理员加入项目成员后导出 project.json 即得管理员令牌（GitLab CE/EE 8.10.3–8.10.5）](web-generic-auth-gitlab-export-member-authentication-token-leak.md) | verified | high | 2026-12-22 |
| [Host 头认证绕过：把 Host 改成 localhost 获取管理员面板](web-generic-auth-host-header-localhost-auth-bypass.md) | verified | high | 2026-11-05 |
| [Host 端口注入 + 悬垂标记窃取重置邮件中的新密码](web-generic-auth-host-header-dangling-markup-password.md) | verified | high | 2026-11-05 |
| [HTTP 重复参数污染：鉴权取第一个 patient_id、取数取最后一个，读隐藏 SYS-ADMIN 记录](web-generic-auth-hpp-duplicate-param-auth-data-mismatch.md) | verified | high | 2026-11-06 |
| [HTTP/1.0 协议降级绕过 403：受保护路径改请求行后放行，并从 302 Location 泄露源站/内网 IP](web-generic-auth-http10-downgrade-403-bypass-origin-ip.md) | verified | high | 2026-12-13 |
| [IceCMS /User/ChangeUser 的 userId 越权（CVE-2023-6760/6761）：普通用户改他人资料并接管管理员账号](web-generic-auth-icecms-user-changeuser-idor.md) | verified | high | 2026-11-09 |
| [IceCMS 内容删除接口按 ID 越权（CVE-2023-6762）：非所有者 token 可删除任意文章与广场内容](web-generic-auth-icecms-delete-by-id-idor.md) | verified | medium | 2026-11-09 |
| [IceCMS 广场/评论接口缺失 JWT 校验（CVE-2023-6757/6758）：未授权读取全站用户表与篡改评论](web-generic-auth-icecms-square-comment-api-missing-jwt.md) | verified | high | 2026-11-09 |
| [ICPAS IP 网络对讲广播系统许可证伪造：硬编码 AES-CBC key/IV + machineCode+800823 固定后缀](web-generic-auth-icpas-license-aes-hardcoded-key-800823.md) | verified | high | 2026-11-07 |
| [ICPAS php/login.php 硬编码后门账号 administrator/800823：密码等于字面量直接返回管理员会话与全部权限](web-generic-auth-icpas-login-php-hardcoded-admin-800823.md) | verified | medium | 2026-11-16 |
| [ICPAS 未授权维护页面：/html/system.html 泄露终端与 ESL 密码，/html/factory.html 用硬编码解锁密码 Rdc070# 进厂家维护](web-generic-auth-icpas-unauth-maintenance-pages-factory-unlock.md) | verified | medium | 2026-11-16 |
| [IDOR 接口面扩展：current/me 替换为数字 ID、老版本接口与兄弟 CRUD 接口猜测](web-generic-auth-idor-current-path-replacement-sibling-crud.md) | verified | high | 2026-11-07 |
| [IM 桌面客户端本地会话状态复制即影子会话：Telegram/Signal/WhatsApp 桌面把会话 token 搬到攻击机即可接管](web-generic-auth-im-desktop-session-token-copy-shadow-session-hijack.md) | verified | medium | 2026-12-19 |
| [inxedu /admin/sysuser/userlist 只校验登录不校验角色：普通用户会话读取全量后台用户信息](web-generic-auth-inxedu-sysuser-userlist-missing-role-check.md) | verified | high | 2026-11-12 |
| [IoT 智能锁签名可预测 + 工厂模式降级导致管理员解锁](web-generic-auth-iot-nfc-lock-predictable-signature-factory-mode.md) | verified | high | 2026-11-05 |
| [IP 登录失败封禁绕过：用自己账号成功登录重置计数器 + Pitchfork 交替字典](web-generic-auth-ip-lockout-reset-by-valid-login-pitchfork.md) | verified | high | 2026-11-12 |
| [jasig cas-client AuthenticationFilter ignorePattern 用原始 URL 子串匹配：/api/guest/../../api/admin 与 /api/admin?a=/api/guest 绕过 CAS 登录](web-generic-auth-cas-client-ignorepattern-raw-url-bypass.md) | verified | high | 2026-11-17 |
| [jeeWMS AuthInterceptor 白名单三处逻辑缺陷：正则放行全部 rest 路由、contains 子串放行与 ? 参数绕过](web-generic-auth-jeewms-authinterceptor-whitelist-regex-contains-bypass.md) | verified | high | 2026-12-10 |
| [Jersey getUriInfo().getPath() + 「含点即文件」判断：用 /api/xxx;. 绕过 JWT 鉴权](web-generic-auth-jersey-getpath-isbasefile-semicolon-dot-jwt-bypass.md) | verified | medium | 2026-11-07 |
| [jQuery-File-Upload 默认上传端未授权列表与删除（IDOR）：GET 返回全部已上传文件 JSON，DELETE ?file= 任意删文件](web-generic-auth-jquery-file-upload-unauth-list-delete-idor.md) | verified | high | 2026-12-18 |
| [JS 断点暴露内部签名函数 + JsRpc + mitmproxy 上游代理：为 Burp 请求自动注入动态签名头](web-generic-auth-jsrpc-mitmproxy-signature-header-injection.md) | verified | high | 2026-11-12 |
| [JSF OA SessionFilter 用 getRequestURI 模糊匹配 login.jsf，;login.jsf 矩阵参数绕过登录](web-generic-auth-oa-jsf-sessionfilter-loginjsf-semicolon-bypass.md) | verified | high | 2026-11-05 |
| [JSON 文本拼接注入：闭合 username 字符串注入重复 permission 键，解析器取第一个值提权](web-generic-auth-json-string-concat-duplicate-permission-injection.md) | verified | high | 2026-12-14 |
| [JSON 非法 Unicode 代理项截断：superadmin\ud888 角色名归一化绕过内部角色限制提权](web-generic-auth-json-invalid-unicode-surrogate-role-truncation.md) | verified | high | 2026-11-08 |
| [JSP/Servlet 未授权改密接口：update_student_security / update_teacher_password 直接按请求 id 更新口令，不校验登录态、归属与旧密码](web-generic-auth-unauth-update-password-by-id-oldpwd-missing.md) | verified | high | 2026-12-12 |
| [JWT 仅校验签名未校验 role 导致垂直越权读取敏感数据](web-generic-auth-jwt-signature-only-role-bypass.md) | verified | high | 2026-11-04 |
| [JWT/OAM 令牌与请求 UID 解耦：合法 authorizationToken 不变、遍历 UID 即可越权登录子系统任意用户](web-generic-auth-jwt-token-uid-decoupled-subsystem-idor.md) | verified | medium | 2026-11-21 |
| [Koa 鉴权中间件未锚定正则匹配整条 URL：查询参数塞 webhooks/trigger 绕过全部鉴权（CVE-2026-31816）](web-generic-auth-unauth-koa-middleware-regex-query-bypass.md) | verified | medium | 2026-11-05 |
| [LDAP 查询页参数注入：报错 Missing RDN inside ObjectClass(document) 定性，*)(attr=* 属性名 fuzz 找 description，再用 *)(description=*flag前缀* 通配匹配回显 flag](web-generic-auth-ldap-rdn-filter-injection-attr-fuzz-wildcard-description-flag.md) | verified | high | 2026-12-20 |
| [LDAP 注入进阶：用 octetStringOrderingMatch（2.5.13.18）逐字节比较 userPassword 字节串，布尔盲注提取 LDAP 密码哈希](web-generic-auth-ldap-octetstring-orderingmatch-userpassword-extract.md) | verified | high | 2026-11-16 |
| [LDAP 登录注入（密码后置比较场景）：objectclass/属性名 fuzz + 通配符布尔盲注 mobile/email + 笛卡尔积枚举用户名](web-generic-auth-ldap-blind-wildcard-attribute-username-enumeration.md) | verified | medium | 2026-12-15 |
| [LearnPress learn_press_accept_become_a_teacher 挂在 plugins_loaded 且无权限校验：未登录请求把任意用户提升为教师角色（CVE-2020-11511）](web-generic-auth-learnpress-accept-become-teacher-unauth-role-escalation.md) | verified | medium | 2026-12-13 |
| [Lodop/C-Lodop 云打印服务默认空口令：admin/guest 初始密码为空，可未授权控制打印输出](web-generic-auth-lodop-print-default-empty-password.md) | verified | medium | 2026-11-12 |
| [LoginAdminFilter 以请求参数 sybz=WZQ 放行：任意 JSP 未授权访问（可配合 /login/../ URI 绕过）](web-generic-auth-loginadminfilter-sybz-param-bypass.md) | verified | medium | 2026-11-05 |
| [mall APP 端 /order/cancelUserOrder 水平越权：orderId 未校验归属可取消他人未付款订单](web-generic-auth-mall-cancel-user-order-idor.md) | verified | high | 2026-11-05 |
| [mall APP 端 /order/paySuccess 水平越权：任意用户把他人订单改为已支付实现 0 元购](web-generic-auth-mall-pay-success-idor-zero-cost-order.md) | verified | high | 2026-11-05 |
| [MantisBT CVE-2017-7615 任意密码重置：verify.php 空 confirm_hash 与 null token 的 PHP 宽松比较绕过](web-generic-auth-mantisbt-cve-2017-7615-empty-confirm-hash-password-reset.md) | verified | high | 2026-11-15 |
| [MetInfo 7.5.0 会员登录 md5 弱比较：注册 QLTHNDT 后用 PJNPDWY 登录，两个 0e 魔术哈希在 == 下互相通过](web-generic-auth-metinfo-member-login-md5-magic-hash.md) | verified | high | 2026-11-16 |
| [MFA 第二步因素验证与账号身份未绑定（账号混合）：用自己账号通过 MFA 后在最终提交替换身份（用户名密码或签名 hidUserId）→ 以受害者/管理员登录](web-generic-auth-mfa-second-factor-unbound-identity-swap.md) | verified | medium | 2026-12-20 |
| [Milvus 9091 管理端口 /expr 弱默认 token：auth=by-dev 未授权执行表达式（CVE-2026-26190）](web-generic-auth-milvus-9091-expr-weak-token-unauth.md) | verified | high | 2026-11-05 |
| [Milvus rootcoord 内部 gRPC 53100 未接认证拦截器：容器网络内直连即 full admin](web-generic-auth-milvus-rootcoord-53100-unauthenticated.md) | verified | high | 2026-11-05 |
| [Milvus sourceid 内部成员后门：base64("@@milvus-member@@") 加伪造 authorization 直接获得 full admin（CVE-2025-64513）](web-generic-auth-milvus-sourceid-header-backdoor-fake-identity.md) | verified | high | 2026-11-05 |
| [MKCMS 5.0 ucenter/repass.php 任意用户密码重置：仅凭 name+email 匹配即先把密码改成 md5(123456)，邮件发送失败也生效](web-generic-auth-mkcms-repass-username-email-match-hardcoded-123456.md) | verified | high | 2026-12-17 |
| [MOVEit Transfer CVE-2024-5806：SFTP 公钥路径被当文件读取，空指纹 Denied+StatusCode0 被误判为部分成功，二次认证冒充任意用户](web-generic-auth-moveit-cve-2024-5806-sftp-key-path-empty-fingerprint.md) | verified | high | 2026-11-08 |
| [MOVEit 无文件利用：guestaccess.aspx Arg12 日志注入 PPK 公钥，SSH 认证直接读取日志文件](web-generic-auth-moveit-sftp-log-poison-ppk-key-plant.md) | verified | high | 2026-11-08 |
| [nbnbk 商城 wx_login 只信 openid 直接签发 access_token：无微信 code/签名校验，任意 openid 登录或创建账号并拿到 API 令牌](web-generic-auth-nbnbk-wx-login-openid-token-issue.md) | verified | high | 2026-11-16 |
| [newbee-mall updateUserInfo 用客户端 userId 重查用户并覆盖 session：两步越权修改他人资料](web-generic-auth-newbeemall-updateuserinfo-userid-session-idor.md) | verified | medium | 2026-11-05 |
| [NewBeeMall /orders/{orderNo}/finish 未校验支付与出库状态：未支付订单可直接完成交易](web-generic-auth-newbeemall-order-finish-unpaid-state-bypass.md) | verified | medium | 2026-11-13 |
| [NewBeeMall /paySuccess 未校验支付真实性：仅凭 orderNo 把待支付订单改为已支付](web-generic-auth-newbeemall-paysuccess-payment-bypass.md) | verified | high | 2026-11-05 |
| [NewBeeMall /personal/updateInfo 按请求体 userId 查询并更新资料：越权修改任意用户信息](web-generic-auth-newbeemall-updateinfo-userid-idor.md) | verified | medium | 2026-11-05 |
| [NewBeeMall DELETE /shop-cart/{id} 未校验购物车项归属：可删除任意用户购物车条目](web-generic-auth-newbeemall-cart-delete-idor.md) | verified | medium | 2026-11-05 |
| [NewBeeMall 后台拦截器用 getRequestURI 前缀判断：/;/admin/index 分号绕过进入后台](web-generic-auth-newbeemall-semicolon-admin-bypass.md) | verified | high | 2026-11-05 |
| [NewBeeMall 订单详情按 orderNo 查询未校验归属：任意登录用户查看他人订单与收货信息](web-generic-auth-newbeemall-order-detail-orderno-idor.md) | verified | high | 2026-11-13 |
| [nginx 1.21.1 前请求行路径解析差异：/query HTTP/1.1/../../api/ping 让前端看到 /api/ping、后端路由到 /query](web-generic-auth-nginx-request-line-path-normalization-bypass.md) | verified | medium | 2026-11-12 |
| [Nginx location 按规范化路径匹配 + WebLogic 忽略分号后路径参数：/any_path;/../to_app 命中 /to_app 却访问任意目录](web-generic-auth-nginx-proxy-pass-no-slash-weblogic-semicolon-path-param-bypass.md) | verified | medium | 2026-12-17 |
| [nginx location 自设 proxy_set_header 重置继承：服务端注入的 X-User-Role 清洗在 /admin/ 失效，客户端自带 admin 角色并借反代注入的 X-Secret 调后台](web-generic-auth-nginx-location-proxy-set-header-reset-role-passthrough.md) | verified | high | 2026-12-10 |
| [Nginx proxy_pass 无尾斜杠原样转发 + WebLogic 把](web-generic-auth-nginx-proxy-pass-no-slash-weblogic-fragment-path-bypass.md) | verified | medium | 2026-12-17 |
| [Nginx UI /api/backup 未授权下载加密备份并在响应头泄露 AES 密钥与 IV（CVE-2026-27944）](web-generic-auth-nginx-ui-backup-unauth-key-leak.md) | verified | high | 2026-11-05 |
| [Nginx 前缀 location + proxy_pass 带 URI 替换：/to_app../other_path 被拼成 /any_path/../other_path，后端归一化后遍历任意路径](web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal.md) | verified | medium | 2026-12-17 |
| [Nginx 反代 proxy_set_header Host 写成 $http_host：原样透传客户端 Host 头（而非按请求行→Host 头→server_name 取值并规范化的 $host），后端 URL 生成被投毒（钓鱼链接/密码重置/SSRF 前置）](web-generic-auth-nginx-proxy-set-header-host-http-host-raw-host-spoofing.md) | verified | medium | 2026-12-20 |
| [Nginx 正则 deny 绕过：/secret 后插入原始 0x85/0xA0 字节，Nginx 不匹配而 Flask 规范化到 /secret](web-generic-auth-nginx-regex-deny-unicode-byte-bypass.md) | verified | high | 2026-11-07 |
| [Nginx 精确 location deny 绕过：/admin/ 后插 \xA0 被 Node.js trim 后命中 /admin](web-generic-auth-nginx-exact-location-deny-trim-bypass.md) | verified | high | 2026-11-08 |
| [Niushop B2C install.php 在 install.lock 判断前 mysql_connect：?action=true 以返回 1/0 作 MySQL 密码爆破 oracle](web-generic-auth-niushop-install-action-dbpassword-brute-oracle.md) | verified | medium | 2026-12-18 |
| [NocoDB 默认开放注册：首个注册者获 SUPER_ADMIN，批量注册无有效限流](web-generic-auth-nocodb-open-signup-first-user-superadmin.md) | verified | high | 2026-11-05 |
| [Node.js 原型链继承键登录绕过：users[用户名] 命中 Object.prototype 方法且省略密码](web-generic-auth-nodejs-prototype-chain-login-bypass.md) | verified | high | 2026-11-05 |
| [NUIMS GetUser/LcpGetUser 显式 UserId 参数越权：读取任意用户资料与 bcrypt 密码哈希](web-generic-auth-nuims-getuser-userid-idor-password-hash.md) | verified | high | 2026-11-09 |
| [Nuxeo NuxeoAuthenticationFilter ACL 绕过：getRequestedPage 在分号处截断命中 login.jsp 白名单，Tomcat 把 /..;/ 规范化后路由到受保护 servlet](web-generic-auth-nuxeo-authenticationfilter-semicolon-tomcat-path-normalization-acl-bypass.md) | verified | high | 2026-12-19 |
| [OA DownloadFilter/ProtectFilter 路径子串白名单绕过（;common.js 与 exclude 接口）](web-generic-auth-oa-downloadfilter-protectfilter-path-substring-bypass.md) | verified | high | 2026-11-05 |
| [OA skey 3DES 令牌伪造：admin|时间戳 + 配置硬编码密钥绕过 Auth/getUserName](web-generic-auth-oa-skey-3des-admin-token-forgery.md) | verified | high | 2026-11-05 |
| [oasys OA 对象级授权缺失：流程查看 particular 只判申请/审批人却不拦截他人 id 枚举，日程 dayremove 凭 rcid 直接删除](web-generic-auth-oasys-flow-particular-schedule-delete-idor.md) | verified | high | 2026-11-14 |
| [OASYS 后台管理控制器缺少角色校验：普通用户会话直接访问 /deptmanage 等部门管理页面（垂直越权）](web-generic-auth-oasys-admin-deptmanage-missing-role-check.md) | verified | medium | 2026-11-11 |
| [Ollama 暴露 0.0.0.0:11434：无认证 API 导致模型管理、推理滥用与配置泄露](web-generic-auth-ollama-unauth-api-model-management.md) | verified | high | 2026-11-05 |
| [OMI WS-Management 认证绕过：不带 Authorization 头即被当作已认证并 root 执行命令（CVE-2021-38647）](web-generic-auth-omi-wsman-missing-authorization-root-rce.md) | verified | high | 2026-11-05 |
| [OurPHP 1.7.5~1.8.3 疑似官方后门：upload_json.php uploadsafe 泄漏口令码与 safecode 前 32 位，GET validation+code 即获 filebox 会话，renam() 后缀黑名单大小写敏感，重命名为 .PHP getshell](web-generic-auth-ourphp-uploadsafe-safecode-leak-filebox-rename-upper-php-getshell.md) | verified | high | 2026-12-17 |
| [parse_str 单参数把查询串注册为局部变量：同名参数直接覆盖校验变量绕过 sha1 相等判断](web-php-var-overwrite-parse-str-querystring-key-check.md) | verified | high | 2026-12-12 |
| [parse_str 解析 Referer 查询串覆盖 $config 数组：new MySQLi 连到攻击者 MySQL，用伪造的 username 查询结果绕过登录校验](web-generic-auth-parse-str-referer-config-overwrite-rogue-mysql-login-bypass.md) | verified | medium | 2026-12-20 |
| [PerfreeBlog /admin/user/update 按请求体 id 更新任意用户资料（含管理员），avatar 未转义在后台用户管理触发存储型 XSS](web-generic-auth-perfreeblog-user-update-idor-avatar-xss.md) | verified | high | 2026-12-11 |
| [PHP '+' 把 md5 十六进制串按数字前缀转数 + 弱比较过等值：md5($pass)+$pass[0] == md5($ua)，再爆破 pass 首字符过 md5($pass[0].$flag)[0]](web-generic-auth-php-plus-numeric-prefix-md5-loose-compare.md) | verified | high | 2026-12-18 |
| [PHP crypt() 固定 salt 00 生成 13 位 DES crypt 口令哈希：库中 00 开头的 ps 值用在线哈希站或 hashcat -m 1500 还原（0044EOfKxmlX2 → 123456）](web-generic-auth-php-crypt-salt-00-des-hash-crack.md) | verified | high | 2026-12-21 |
| [PHP is_numeric 与 switch 松散比较不一致：is_numeric('2 ') 为 false 不触发 die，switch 却把带尾随空格的 '2 ' 松散等于 2 命中 case 2，p2=2%20 绕过“不能是数字”的过滤](web-generic-auth-php-isnumeric-trailing-space-switch-bypass.md) | verified | medium | 2026-12-20 |
| [PHP md5 严格比较 + 数组参数类型混淆：a[]=1&b[]=2 让 null === null 成立](web-generic-auth-php-md5-array-strict-comparison-bypass.md) | verified | high | 2026-11-06 |
| [PHP md5 弱比较遇错误码整数：构造 2025 前缀 MD5 绕过登录](web-generic-auth-php-md5-loose-comparison-error-code.md) | verified | high | 2026-11-05 |
| [PHP Session 文件任意写入伪造会话：备份文件名可控把 admin|b:1; 写进 /tmp/sess_<id>](web-generic-auth-php-session-file-write-forge.md) | verified | high | 2026-11-12 |
| [PHP session.upload_progress 自动建会话绕过 isset($_SESSION) 门禁：直连内部脚本跳过入口过滤实现 SQL 注入](web-generic-auth-php-session-upload-progress-isset-gate-bypass.md) | verified | high | 2026-11-17 |
| [PHP session_id() 采用请求参数导致的会话固定：XiaoCMS POST session_id 与 YxCMS GET sessionid 复用管理员会话](web-generic-auth-php-session-id-request-param-fixation.md) | verified | high | 2026-12-14 |
| [PHP strcmp 数组参数绕过密码校验：strcmp() 收到数组时告警并返回 0（PHP 5.3 前）或 NULL，if(strcmp('*****',$password)) 判假走 else，POST password[]=admin 直接通过](web-generic-auth-php-strcmp-array-argument-return-zero-password-bypass.md) | verified | medium | 2026-12-20 |
| [PHP 会话固定（Cookie 预置）：构造页面用 document.cookie 写入攻击者选定的 PHPSESSID 并诱导登录，登录后不轮换会话 ID 即复用接管会话](web-generic-auth-php-session-fixation-cookie-plant.md) | verified | medium | 2026-12-17 |
| [PHP 双人复核绕过：不同输入 240610708/QNKCDZO 的 MD5 同为 0e 前缀，== 判等且 !== 判不等](web-generic-auth-php-md5-magic-hash-pair-double-verify.md) | verified | high | 2026-11-06 |
| [PHP 变量变量覆盖 $config 对象为数组：array_merge + $$key 绕过 isAdmin 严格比较](web-generic-auth-php-variable-variable-config-array-bypass.md) | verified | high | 2026-11-06 |
| [PHP 弱比较绕过：a=QNKCDZO（全大写 0e 魔数哈希）+ b=0x6156（is_numeric 认十六进制）+ strtr(≤4 字符) 把 md5 字母替换成数字，凑出两个 0e 数字串相等](web-generic-auth-php-isnumeric-hex-strtr-md5-0e-forge-bypass.md) | verified | high | 2026-12-16 |
| [PHP 拼写错误 return flase 变成真值字符串：strlen=32 且 trim 后为空的空白/NUL shared_key 绕过 checkSharedKey 的 if (!$logres) 校验](web-generic-auth-php-return-flase-typo-truthy-string-bypass.md) | verified | high | 2026-12-17 |
| [PHP 松散比较 token 绕过：0e 数字串与库中 token 相等，/user 接口泄露全量账号与 PII](web-generic-auth-php-loose-comparison-token-0e-bypass.md) | verified | high | 2026-11-05 |
| [PHP 注册接口 array_keys 拼 INSERT 列名（请求数组键即列名）：附加 role=1 字段创建管理员，登录写 $_SESSION['role'] 后访问条件门控 eval 后门](web-generic-auth-register-insert-array-keys-role-admin.md) | verified | high | 2026-12-16 |
| [PHP 电商注册 invadr 数组参数 mass assignment：提交 oxuser__ 前缀键覆盖用户表任意字段（含主键），改写默认管理员用户名/密码哈希接管后台（CVE-2016-5072）](web-generic-auth-php-array-param-mass-assignment-admin-overwrite.md) | verified | high | 2026-12-20 |
| [PHP 登录硬编码万能口令分支：password 等于固定串即复制成功登录逻辑，任意用户名（含 admin）可登录](web-generic-auth-php-login-hardcoded-master-password-branch.md) | verified | high | 2026-11-17 |
| [PHP 继承链空方法覆写鉴权绕过：信呼OA ActionNot::logincheck 空实现让 login/api 接口免登录](web-generic-auth-xinhu-logincheck-empty-inheritance-bypass.md) | verified | high | 2026-11-07 |
| [PHP 认证判断括号错位 + trim 空字节绕过：auth=%00 使 trim 后为空，绕过 user_pass 比对](web-generic-auth-php-trim-comparison-null-byte-bypass.md) | verified | high | 2026-11-09 |
| [PHP 认证空表回退内置默认管理员 admin/admin123（getAllUser 查询失败返回硬编码记录）+ 固定 SECRET 加盐 MD5（md5(password.SECRET)）与 raw=1 哈希直登分支](web-generic-auth-php-empty-user-fallback-default-admin-salted-md5.md) | verified | medium | 2026-12-16 |
| [PHP 验证码 session 未初始化：不请求验证码图片、verifycode 留空即弱比较通过并爆破后台](web-generic-auth-captcha-unset-session-empty-bypass.md) | verified | high | 2026-11-15 |
| [PHPYUN 人才系统简历更新 update_once 只按 id 定位且接收整个 POST：任意会员可改他人简历字段（置顶/改归属）](web-generic-auth-phpyun-resume-update-once-idor-mass-assignment.md) | verified | high | 2026-12-09 |
| [PowerJob 鉴权注解缺失：/user/list 未授权枚举用户与 /openApi/* 未授权触发调度任务](web-generic-auth-powerjob-missing-apipermission-unauth-endpoints.md) | verified | high | 2026-11-07 |
| [PWM 配置管理器弱口令：改 LDAP URL 指向 Responder 捕获域账号明文](web-generic-auth-pwm-config-editor-ldap-url-responder.md) | verified | high | 2026-11-05 |
| [Qdrant 分布式内部 6335 gRPC 认证缺陷：只读 key 或匿名可改集群拓扑](web-generic-auth-qdrant-internal-grpc-auth-bypass.md) | verified | high | 2026-11-04 |
| [RAGFlow 分享 beta 泄露 uuid1 载体：枚举 time_low 推导 API key（CVE-2025-69286）](web-generic-auth-ragflow-share-beta-uuid1-api-key-derivation.md) | verified | high | 2026-11-05 |
| [reCAPTCHA v2 自动化绕过：Puppeteer 驱动浏览器 + 2Captcha API 两步取 token 注入隐藏 g-recaptcha-response，slowMo 规避页面竞态](web-generic-auth-recaptcha-v2-puppeteer-2captcha-token-injection.md) | verified | high | 2026-12-18 |
| [Redis 短信验证码可被覆写：拿到 Redis 写权限后 SET 预测键值绕过短信登录](web-generic-auth-redis-otp-key-overwrite-sms-login.md) | verified | high | 2026-12-13 |
| [RequestDispatcher.forward 内部转发绕过仅 REQUEST 派发的鉴权 Filter](web-generic-auth-requestdispatcher-forward-filter-bypass.md) | verified | medium | 2026-11-07 |
| [REST 视频接口方法枚举 + user→admin 路径替换：普通用户删除他人视频（BFLA）](web-generic-auth-bfla-rest-method-fuzz-admin-path-video-delete.md) | verified | high | 2026-11-15 |
| [roleId/roleIds 参数篡改：从学生账号创建管理员与超级管理员](web-generic-auth-roleid-roleids-parameter-tampering-admin.md) | verified | high | 2026-11-05 |
| [RSA 签名只绑定 sum(data)*len(data)：校验和碰撞复用签名执行任意脚本](web-generic-auth-rsa-signature-weak-checksum-collision-exec.md) | verified | high | 2026-11-06 |
| [RuoYi 角色授权接口 /system/role/authUser/selectAll 只校验 role:edit 权限点：roleId/userIds 客户端可控，可任意为用户批量赋角色](web-generic-auth-ruoyi-role-authuser-selectall-missing-role-scope.md) | verified | medium | 2026-11-17 |
| [RustFS NodeService gRPC 硬编码管理令牌导致未授权节点管理接口调用](web-generic-auth-rustfs-grpc-hardcoded-token-bypass.md) | verified | high | 2026-11-05 |
| [SAML NameID 中插入 XML 注释分裂文本节点：签名规范化忽略注释仍有效，部分 XML 库只取首段文本导致身份伪造](web-generic-auth-saml-nameid-xml-comment-text-split.md) | verified | medium | 2026-12-17 |
| [SAML XML 签名包装（XSW-1~8）：验签按 ds:Reference URI 定位、业务按树导航取数，复制/嵌套断言让 SP 采信未签名断言](web-generic-auth-saml-xml-signature-wrapping-xsw.md) | verified | medium | 2026-12-16 |
| [SAML 响应注入伪造 DigestValue：XPath // 全局选取让摘要校验命中攻击者节点，签名不变即任意身份登录（CVE-2024-45409）](web-generic-auth-saml-xpath-digestvalue-signature-bypass.md) | verified | high | 2026-12-11 |
| [SeaCMS 7.2 前台找回密码 repswcode 默认/重置后固定为 y：POST member.php?mod=repsw4 即可重置任意用户密码](web-generic-auth-seacms72-repswcode-default-y-password-reset.md) | verified | high | 2026-12-18 |
| [secure_file_priv=NULL 无法 outfile 写马时：借 phpMyAdmin 数据库权限直接 INSERT CMS 管理员表自建账号（自设 md5 密码）登录后台](web-generic-auth-secure-file-priv-null-db-insert-cms-admin.md) | verified | medium | 2026-12-15 |
| [Sekiro(自建 WebSocket JSRPC)+Yakit 热加载 fuzzer 标签：不还原混淆算法，用浏览器原生 sign 函数批量代签](web-generic-auth-sekiro-jsrpc-yakit-hotload-rensign-batch.md) | verified | high | 2026-11-08 |
| [Selenium 浏览器自动化驱动登录爆破：绕过前端 JS 加密并自动识别图形验证码](web-generic-auth-selenium-browser-automation-login-bruteforce.md) | verified | high | 2026-11-15 |
| [Servlet 权限表达式在 session 角色为 null 时放行导致未登录访问业务](web-generic-auth-servlet-null-role-fail-open.md) | verified | high | 2026-11-04 |
| [SessionFilter 用请求参数 userName 查缓存会话：管理员在线时可取回其 SessionNameVO 绕过鉴权](web-generic-auth-sessionfilter-username-cache-key-session-hijack.md) | verified | medium | 2026-11-05 |
| [Shopify Exchange 商户数据接口未授权 IDOR：/shops/<storeName>/revenue_data.json 与 traffic_data.json 按店名枚举泄露数千家商店收入与流量](web-generic-auth-shopify-exchange-store-revenue-traffic-unauth-idor.md) | verified | high | 2026-12-16 |
| [SiteServer CMS 登录验证码与账号分开验证：跳过 captcha check 接口直接 POST login 接口绕过验证码](web-generic-auth-siteserver-captcha-check-api-separate-login-bypass.md) | verified | high | 2026-12-17 |
| [SmartAdmin 3.13.0 DEV/TEST 环境数字 token 直登超管：isDevDebugNumberToken 触发 sa-token switchTo 拼接管理员员工前缀](web-generic-auth-smartadmin-dev-debug-number-token-admin.md) | verified | high | 2026-12-11 |
| [SmarterMail force-reset-password 匿名接口 IsSysAdmin 分支跳过旧密码校验：重置管理员密码进后台命令执行](web-generic-auth-smartermail-force-reset-password-anonymous-admin.md) | verified | high | 2026-11-05 |
| [Spring AOP @DePermissions 注解鉴权：受保护参数缺省为空时 access() 直接 return true，AND 逻辑被绕过](web-generic-auth-aop-annotation-empty-arg-bypass.md) | verified | medium | 2026-11-13 |
| [Spring Boot @IgnoreAuth 免鉴权 resetPass：username 参数直接重置任意用户为 123456，默认管理员接管](web-generic-auth-ignoreauth-resetpass-username-hardcoded-password.md) | verified | high | 2026-11-07 |
| [Spring Boot RBAC 删除用户接口只按 userId 删除：低权用户越权删除同级/任意用户](web-generic-auth-spring-rbac-delete-user-idor.md) | verified | high | 2026-11-07 |
| [Spring Security 放行 /setup/** 导致安装向导未下线：重跑安装连接自有 MySQL 初始化，覆盖管理员密码接管 OA](web-generic-auth-oa-setup-unauth-reinstall-admin-password.md) | verified | high | 2026-11-12 |
| [SQL 注入取管理员 UID 后利用“仅 UID 登录”直接接管管理员](web-generic-auth-sqli-admin-uid-uid-only-login.md) | verified | high | 2026-11-06 |
| [SQL 注入拖出 session 表后复用高权限用户 session 值作 Cookie：无需口令直接登录后台](web-generic-auth-db-session-table-cookie-login.md) | verified | medium | 2026-12-14 |
| [SQL 注入读 WordPress 同步插件认证缓存（wp_options 中序列化的 user_id+key）→ 按 sha256(user_id.action.json(args).key.salt) 伪造签名调 manage-users 动作新增管理员](web-generic-auth-wordpress-sync-plugin-cache-key-sqli-signed-manage-users-admin.md) | verified | medium | 2026-12-22 |
| [SQLi 只拿到密文也能登录（传输与存储密文一致）：前端把口令哈希后提交、后端直接与库内哈希比对，这样拖库拿到的口令摘要无需破解即可当密码重放登录](web-generic-auth-sqli-hash-passthehash-same-cipher-transit-stored-login.md) | verified | medium | 2026-12-15 |
| [SSM 网校用户中心 updateUser 水平越权：客户端可控 user.userId 直接作为 MyBatis UPDATE 的 WHERE 主键修改他人资料](web-generic-auth-ssm-edu-updateuser-userid-horizontal-idor.md) | verified | high | 2026-12-20 |
| [SSO IdP 固定名 JSONP authToken.js 向任意源泄露认证 token：跨站重放 token 到各 RP 的 xdm-auth 接口换取会话 Cookie 接管账户](web-generic-auth-sso-jsonp-authtoken-leak-account-takeover.md) | verified | high | 2026-11-20 |
| [SSO 免密登录接口藏在登录过滤器放行的 /css 静态路径下：按用户名查库后直接 login()，无密码登录任意已有用户](web-generic-auth-sso-passwordless-login-filter-whitelist-route.md) | verified | high | 2026-11-21 |
| [SSO 子应用绕过 SSO 自建 register 认证：仅校验手机号即签发 token 导致任意用户登录（含双层加密+sign 复刻绕过）](web-generic-auth-sso-subapp-register-mobile-identity-any-user-login.md) | verified | high | 2026-11-11 |
| [SSO 统一登录口无验证码：按泄露的工号规则构造字典爆破高权限账号，一次登录打通全部接入系统](web-generic-auth-sso-no-captcha-employee-id-pattern-bruteforce.md) | verified | low | 2026-11-14 |
| [stay-logged-in Cookie 可预测：base64(username:md5(password)) 构造与离线口令爆破](web-generic-auth-stay-logged-in-cookie-base64-username-md5-password.md) | verified | high | 2026-11-12 |
| [svg-captcha 默认配置 SVG 验证码识别：字符 path 的 d 属性长度与字符一一对应，按长度查表、同长冲突用最小 x/y 区分，实现自动化识别绕过](web-generic-auth-svg-captcha-path-length-recognition.md) | verified | high | 2026-12-14 |
| [Swagger 文档暴露未鉴权批量导出接口：startIndex/endIndex 控制行数，一次拉取 2000 条含身份证的 xlsx](web-generic-auth-swagger-unauth-export-xlsx-pii-dump.md) | verified | high | 2026-11-08 |
| [Swagger 暴露未授权用户增删接口导致账号创建与批量删除](web-generic-auth-swagger-unauth-user-management.md) | verified | high | 2026-11-05 |
| [Teleport 堡垒机（tp4a）登录绕过：JSON 密码字段传 null 使 Python None 跳过密码校验，任意已有账户直接登录](web-generic-auth-teleport-tp4a-password-null-login-bypass.md) | verified | high | 2026-11-15 |
| [Teleport 堡垒机（tp4a）系统日志接口未鉴权：/system/get-logs 不带会话即可读取登录日志（用户名、来源 IP、消息）](web-generic-auth-teleport-tp4a-unauth-syslog-get-logs.md) | verified | high | 2026-11-15 |
| [TestLink 默认管理员 admin/admin 且安装目录未清理：/install/ 重装向导暴露，默认口令登录与重装接管风险](web-generic-auth-testlink-default-admin-install-dir-reinstall.md) | verified | medium | 2026-11-16 |
| [ThinkPHP 后台控制器 Super::sdel() 漏调 checklogin()：未登录可遍历 uid 删除任意管理员账号](web-generic-auth-thinkphp-admin-sdel-missing-checklogin-account-delete.md) | verified | high | 2026-12-18 |
| [ThinkPHP 应用 setsession 任意键值写 Session：value[id] 数组注入 $_SESSION['user']，仅判非空的 check_login 被绕过](web-generic-auth-thinkphp-setsession-arbitrary-session-write-login-bypass.md) | verified | medium | 2026-11-17 |
| [ThinkPHP5 公共 trait 控制器 CRUD 无鉴权 + var_ajax 参数伪装 isAjax：未授权任意表增删改查并写 XSS](web-generic-auth-thinkphp-trait-controller-noauth-crud-ajax-param.md) | verified | high | 2026-11-15 |
| [ThinkPHP5 后台控制器 _initialize 只取 Session 不判空：未授权 PUT id/username 直接重置管理员账号密码](web-generic-auth-thinkphp-admin-initialize-session-null-unauth-password-update.md) | verified | high | 2026-11-15 |
| [ThinkPHP5 微盘后台 Cookie 伪造：denglu=think:{otype,userid,token} 中 token 为硬编码口令 MD5，改 otype=3 直接登录后台](web-generic-auth-thinkphp5-denglu-cookie-hardcoded-md5-token-otype-forge.md) | verified | high | 2026-11-21 |
| [Tmall_demo AdminPermissionFilter 用 contains 放行 /admin/login 与 /admin/account，/admin/login/../../tmall/ 穿越未授权访问后台](web-generic-auth-tmall-adminpermissionfilter-contains-login-account-bypass.md) | verified | high | 2026-11-07 |
| [Token 续期拦截器信任 User-Id/User-Name 请求头：任意用户签发 admin JWT 鉴权绕过](web-generic-auth-token-renewal-trusted-user-headers-admin-jwt.md) | verified | high | 2026-11-06 |
| [Undertow 分号路径解析差异鉴权绕过：Filter 按分号前路径匹配、Spring Controller 去分号并归一化后匹配 `..;/` 后路径](web-generic-auth-undertow-semicolon-path-filter-controller-bypass.md) | verified | high | 2026-12-14 |
| [Vendure 跨渠道子实体 IDOR（GHSA-7qvr-c5vf-xxfh）：裸 ID 全局加载 + 父订单渠道断言缺失](web-generic-auth-vendure-cross-channel-child-entity-idor.md) | verified | high | 2026-11-05 |
| [VIP 课程接口直接返回付费音频 CDN 直链：未开通会员也能下载播放](web-generic-auth-vip-course-direct-media-url-leak.md) | verified | high | 2026-11-07 |
| [Vitest Browser Mode userEvent.upload 绕过 server.fs 读取宿主任意文件（CVE-2026-73653）](web-generic-auth-vitest-browser-upload-arbitrary-file-read.md) | verified | high | 2026-11-05 |
| [Vitest Browser Mode 写盘/删除/artifact 外带命令绕过 allowWrite 统一闸门（CVE-2026-73653）](web-generic-auth-vitest-browser-write-delete-artifact-exfil.md) | verified | medium | 2026-11-05 |
| [Vue SPA 仅在前端校验路由守卫导致隐藏管理页面暴露](web-generic-auth-vue-router-frontend-guard-bypass.md) | verified | high | 2026-11-05 |
| [Vue 站点前端 signature 校验的 HTTP 代理自动重签：signature=md5(按 key 排序的 key+value 拼接串 + 运行时 key)，key 直接从未授权 ?vcode/key 接口取得，tornado 代理为 sqlmap/burp 流量逐包重算 md5str/signature](web-generic-auth-http-proxy-auto-resign-md5-sorted-key-api.md) | verified | high | 2026-12-15 |
| [watchbird 控制台密码验证不在自身防 DDoS 覆盖内：可无限爆破，响应长度区分正确口令](web-generic-auth-rasp-console-login-bruteforce-rate-limit-gap.md) | verified | medium | 2026-11-08 |
| [Web LDAP 认证注入：filter 通配符绕过登录、attr 参数任意属性枚举与域外密码喷洒](web-generic-auth-ldap-filter-wildcard-attr-enum-spray.md) | verified | high | 2026-11-14 |
| [Web 根目录残留 start.sh 泄露数据库与管理后台凭据导致后台接管](web-generic-auth-start-script-credential-leak-admin-takeover.md) | verified | medium | 2026-11-07 |
| [web.xml 枚举到 /userDownload：UserBatchDownloadServlet 无鉴权直接回写 userlist.xls，未登录下载全量账号表（登录名/密码/部门/MAC/手机号）](web-generic-auth-userbatchdownload-servlet-unauth-userlist-xls.md) | verified | high | 2026-12-10 |
| [WordPress <= 5.2.3 未授权查看私密/回收站页面（CVE-2019-17671）：static=0 触发页面查询 + order=asc 把 public 页面排到首位绕过登录状态检查](web-generic-auth-wordpress-cve-2019-17671-static-query-var-private-page-view.md) | verified | high | 2026-12-14 |
| [WordPress IMPress for IDX Broker 的 wp_ajax create/delete_dynamic_page 缺能力校验：订阅者可修改并永久删除任意 wrapper 页面（CVE-2020-9514）](web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability.md) | verified | high | 2026-11-22 |
| [WordPress InfiniteWP Client < 1.9.4.5：add_site/readd_site 分支跳过签名鉴权，username 参数直接 wp_set_auth_cookie 登录后台](web-generic-auth-wordpress-infinitewp-client-add-site-cookie-bypass.md) | verified | high | 2026-12-14 |
| [WordPress post.php 的 GET post 与 POST post_ID 不一致：contributor 用自己帖子换 add-post nonce 后 wp_insert_post 创建任意 post_type](web-generic-auth-wordpress-post-php-get-post-vs-post-id-post-type-nonce-bypass.md) | verified | high | 2026-12-19 |
| [WordPress Profile Builder 注册邮箱前导空格：校验用 trim 而查重用原值，自动登录再 trim 命中已有账号接管（CVE-2024-6695）](web-generic-auth-wordpress-profile-builder-email-leading-space-autologin-takeover.md) | verified | high | 2026-12-13 |
| [WordPress Rank Math SEO 插件 updateMeta REST 路由漏写 permission_callback：未授权调用 update_metadata 改写 wp_capabilities/wp_user_level 把订阅者提权为管理员](web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation.md) | verified | high | 2026-12-13 |
| [WordPress Really Simple SSL 插件 2FA onboarding 鉴权失败不中止：任意 user_id 进入 token 校验并爆破接管（CVE-2024-10924）](web-generic-auth-wordpress-really-simple-ssl-2fa-onboarding-fail-open-any-user.md) | verified | high | 2026-12-13 |
| [WordPress SignUp & SignIn 插件 rand() 生成 4 位激活码且无速率限制：未认证爆破接管账号（CVE-2026-12417）](web-generic-auth-wordpress-plugin-pravel-activation-code-bruteforce.md) | verified | high | 2026-11-05 |
| [WordPress 插件 register_rest_route 省略 permission_callback：Brevo Sendinblue 订阅接口未授权可调（CVE-2025-66128）](web-generic-auth-wordpress-rest-route-missing-permission-callback.md) | verified | high | 2026-11-05 |
| [WordPress 插件 REST 回调只查用户名与角色不验密码：任意密码冒充管理员（CVE-2026-9179）](web-generic-auth-wordpress-rest-header-password-check-missing.md) | verified | high | 2026-11-05 |
| [WordPress 插件把 is_admin() 当权限校验且注册 wp_ajax_nopriv_：admin-ajax.php 下 is_admin() 恒真，未认证用户可调 CSV 导入创建任意事件（EventON）](web-generic-auth-wordpress-is-admin-nopriv-ajax-csv-import.md) | verified | high | 2026-12-20 |
| [WordPress 插件把 is_admin() 当权限校验：订阅者可调后台 AJAX，ZIP 解压到 Web 目录 getshell（Crelly Slider ≤1.3.4）](web-generic-auth-wordpress-is-admin-misuse-subscriber-ajax-zip-rce.md) | verified | high | 2026-12-14 |
| [WordPress 角色 capability 持久化在数据库、限制只靠插件运行时 map_meta_cap 过滤器：WooCommerce 的 shop_manager 自带 edit_users，插件被禁用后过滤器消失，shop manager 即可编辑 admin 账户改密码接管站点](web-generic-auth-wordpress-woocommerce-shop-manager-edit-users-plugin-disabled-admin-takeover.md) | verified | high | 2026-12-20 |
| [XFF 白名单伪造被前置反代覆盖时，改把该入口当正向代理访问 http://127.0.0.1:5000：由目标本机发起的回环请求通过 127.0.0.0/8 白名单](web-generic-auth-forward-proxy-loopback-xff-whitelist-bypass.md) | verified | medium | 2026-12-21 |
| [XML 登录用 !strpos($s,'<')||!strpos($s,'>') 判断：< 在首位时 strpos 返回 0 被取反为真，user/pass 未转义拼进 XML 造成结构注入](web-generic-auth-strpos-negation-xml-login-injection.md) | verified | high | 2026-12-13 |
| [xxl-job 3.1.1 /jobinfo/remove 普通用户越权删除任意任务](web-generic-auth-xxl-job-jobinfo-remove-idor.md) | verified | high | 2026-11-05 |
| [xxl-job 3.1.1 /joblog/getJobsByGroup 普通用户越权枚举任意分组任务](web-generic-auth-xxl-job-getjobsbygroup-jobgroup-idor.md) | verified | high | 2026-11-05 |
| [YCCMS 3.4 AdminAction.update 无权限校验：未登录 POST username/password/notpassword 直接改写 admin(id=1) 口令并登录](web-generic-auth-yccms-admin-update-password-noauth.md) | verified | high | 2026-11-17 |
| [YCCMS 3.4 登录验证码只校验一次且不刷新：同一会话复用验证码配合 Burp Intruder 爆破 admin 口令（响应 2/1 判定）](web-generic-auth-yccms-captcha-reuse-login-bruteforce.md) | verified | medium | 2026-11-17 |
| [Yii API BaseApiController::behaviors 把 OPTIONS 与免鉴权 action 并列：OPTIONS 请求绕过 authenticator 直接执行受保护 action 返回数据](web-generic-auth-yii-baseapi-controller-options-method-auth-bypass.md) | verified | high | 2026-11-11 |
| [Yii OA AuthController::actionWithub 硬编码密钥 + md5(username+key) token：伪造 token 未授权登录任意已存在用户](web-generic-auth-yii-oa-withub-hardcoded-md5-token-arbitrary-login.md) | verified | high | 2026-11-11 |
| [ZBZCMS run_ajax.php 未授权任意表插入：run=add 直插 admin 表或 run=admin 自动哈希口令，凭空创建管理员账号](web-generic-auth-zbzcms-run-ajax-insert-admin-account.md) | verified | high | 2026-11-16 |
| [zzzcms 后台登录验证码仅在 adminname Cookie 为空时读取：Set-Cookie 名泄露前缀，置为非空即可无验证码爆破口令](web-generic-auth-captcha-cookie-nonempty-skip-bruteforce.md) | verified | high | 2026-12-14 |
| [“暂无数据”页面里隐藏 Form 的 action 未鉴权：给 hidden input 的卡号补 value 并提交，越权进入他人账单分期信息页](web-generic-auth-hidden-form-action-card-value-idor.md) | verified | high | 2026-12-18 |
| [一次性 CSRF token 保护的登录爆破：逐请求取 token（Python Session 循环 / Burp Grep-Extract + Recursive grep + 单线程 Pitchfork）](web-generic-auth-csrf-token-login-bruteforce-recursive-grep.md) | verified | high | 2026-11-14 |
| [万户OA SetCharacterEncodingFilter 三种鉴权绕过：特征路径穿越、XFF 白名单与扩展名解析](web-generic-auth-whir-ezoffice-characterencoding-filter-bypass.md) | verified | high | 2026-11-07 |
| [下单接口 couponId 参数越权：使用他人新用户优惠券完成折扣下单](web-generic-auth-coupon-id-parameter-tampering-idor.md) | verified | high | 2026-11-07 |
| [不可遍历 ID 的两段式越权：先用可遍历查询接口泄露 openid，再用 openid 打 myRegistration 获取 PII](web-generic-auth-idor-openid-leak-enumerable-query-chain.md) | verified | high | 2026-11-07 |
| [业务接口关联对象过返 PII：createUser/verifier 字段泄露姓名、邮箱、手机号与身份证号](web-generic-auth-related-object-pii-overreturn.md) | verified | medium | 2026-11-08 |
| [两步式验证码改密绕过：第二步信任客户端 step/passed_captcha 参数，跳过验证直接改密（DVWA Insecure CAPTCHA Low/Medium）](web-generic-auth-captcha-two-step-client-state-parameter-bypass.md) | verified | high | 2026-11-14 |
| [两步认证登录链：未授权 /password/{username} + 隐藏 user_id + X-UserId 头信任导致任意用户身份伪造](web-generic-auth-two-step-password-hidden-userid-header-trust.md) | verified | high | 2026-11-05 |
| [云网OA 登录 AES 解密失败只记日志不抛异常：明文口令原样进入认证比对，前端加密形同虚设](web-generic-auth-cloudweb-oa-login-aes-decrypt-failure-plaintext-fallback.md) | verified | high | 2026-12-12 |
| [交易明细“详情”已鉴权但“显示所有/保存所有”批量导出接口（showAllDetail.do）按 fileName 标识用户：遍历 fileName 批量读取并下载他人交易明细](web-generic-auth-transaction-showall-batch-export-filename-idor.md) | verified | high | 2026-12-18 |
| [人机验证（CAPTCHA）服务端校验的 HTTP 参数污染绕过：应用字符串拼接 response 与 secret，在 response 注入服务公开的测试 secret（恒通过密钥），校验 API 取首个同名参数即判 success](web-generic-auth-captcha-hpp-verify-url-inject-test-secret-bypass.md) | verified | high | 2026-12-21 |
| [从 SQL 注入拖库获得接口配置后批量测试 /user/addUI.shtml 等接口越权创建管理员](web-generic-auth-db-exported-api-config-user-add-privesc.md) | verified | medium | 2026-11-16 |
| [从数据库 hash 爆破结果归纳口令规律：组织英文简写+数字+特殊符位置拼出定向字典破后台](web-generic-auth-hash-pattern-org-abbrev-dictionary.md) | verified | medium | 2026-11-15 |
| [代理历史响应长度异常定位未鉴权 user/all 接口：全站手机号与密码哈希泄露](web-generic-auth-proxy-history-unauth-user-all-leak.md) | verified | medium | 2026-11-05 |
| [任意文件读取读走找回密码加密盐（配置文件 PWDHASH）：按 encrypt(email/k/time) 公式自造重置链接，24 小时内重置任意用户密码](web-generic-auth-password-reset-forge-config-salt-file-read.md) | verified | high | 2026-12-22 |
| [任意用户密码重置：找回密码第一步在密保校验前把 UID 写入 Session，第二步仅凭 Session 改密](web-generic-auth-password-reset-session-set-before-security-check.md) | verified | high | 2026-11-13 |
| [任意用户密码重置：重置表单 username 隐藏字段可篡改](web-generic-auth-password-reset-username-tampering.md) | verified | high | 2026-11-05 |
| [会话固定：config 参数把任意键值写入 session（含 JSESSIONID），诱导管理员绑定攻击者会话后复用其认证态执行预置命令](web-generic-auth-session-fixation-config-param-attribute-control.md) | verified | high | 2026-12-14 |
| [信呼 OA publicsaveAjax 任意表/字段写入导致垂直与水平越权](web-generic-auth-xinhu-publicsave-arbitrary-table-write.md) | verified | high | 2026-11-05 |
| [修改绑定手机号多步流程逻辑缺陷：篡改原手机号校验响应为「校验正确」绕过验证，或单独调用「提交新手机号并获取验证码」步骤跳过前序校验](web-generic-auth-phone-rebind-response-tamper-step-skip.md) | verified | medium | 2026-12-15 |
| [修改绑定邮箱无二次验证 → 密码重置邮件改道 → 账号接管](web-generic-auth-email-change-no-verification-password-reset-takeover.md) | verified | high | 2026-11-05 |
| [修改资料表单 oldpwd 字段回显当前密码哈希：view-source 即可拿到 hash，且后端直接比对 hash，拿到 hash 可直接重放改密](web-generic-auth-change-password-form-hash-echo-pass-the-hash.md) | verified | medium | 2026-12-18 |
| [先过滤后 toUpperCase：土耳其无点 ı 大写为 I，注册出 ADMIN 绕过 admin 关键词过滤](web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass.md) | verified | high | 2026-11-11 |
| [公链钱包 Web UI 鉴权缺陷：前端路由先渲染后校验 + 钱包 Controller 消息接口无认证，未登录可枚举/删除/创建地址](web-generic-auth-public-chain-wallet-ui-unauth-api-frontend-route-first.md) | verified | high | 2026-11-12 |
| [内容站付费章节越权：64 位内容 ID 按 2^32 步进打包，预览/免费 URL 规律爆破取得付费章节全文](web-generic-auth-content-site-packed-id-2pow32-step-paywall-bypass.md) | verified | medium | 2026-11-12 |
| [前后端分离登录只信 resultCode：把失败响应改成 resultCode=0 直接进入后台](web-generic-auth-login-resultcode-response-tamper-bypass.md) | verified | medium | 2026-11-11 |
| [前端 AES key/iv 存 sessionStorage 刷新即失效：把 UA 改成 QQ 浏览器触发 localStorage 分支，让 JSRPC/Burp 加解密链路保持动态密钥稳定](web-generic-auth-frontend-aes-key-iv-sessionstorage-localstorage-ua-stability.md) | verified | high | 2026-11-11 |
| [前端 AES-ECB 硬编码密钥 + 仅凭学号查询：毕业报告系统批量泄露学生身份证与学籍 PII](web-generic-auth-frontend-aes-ecb-hardcoded-key-student-id-pii-enumeration.md) | verified | high | 2026-11-07 |
| [前端 chunk 泄露 OAuth clientId/appId：Basic btoa(clientId:appId) 换 token 后拼 userId 登录参数实现任意用户登录](web-generic-auth-oauth-basic-clientid-appid-userid-login-takeover.md) | verified | high | 2026-11-08 |
| [前端 JS 暴露未授权 REST API：/api/todos/<id>/ 按自增数字遍历读取全部待办对象（IDOR 枚举）](web-generic-auth-rest-api-sequential-id-enumeration-todo.md) | verified | medium | 2026-12-17 |
| [前端 JS 泄露管理员账号 + 找回密码按用户名回显手机号：管理员 PII 与账号清单批量泄露](web-generic-auth-js-admin-username-reset-phone-echo.md) | verified | medium | 2026-11-08 |
| [前端 JS 泄露隐藏接口：新注册账号调 list 拿他人记录，再用返回数据调 update/delete 越权](web-generic-auth-js-route-leak-idor-update-delete.md) | verified | high | 2026-11-07 |
| [前端 JS 生成 TOTP 的校验可被复现：共享密钥/digits/interval 在前端泄露，pyotp 按同参数本地生成有效 OTP 绕过二次校验](web-generic-auth-client-side-totp-js-secret-replay-pyotp.md) | verified | high | 2026-12-15 |
| [前端 MD5 签名逆向与 JSRPC+autoDecoder 运行时动态代签绕过签名校验](web-generic-auth-js-signature-jsrpc-autodecoder.md) | verified | high | 2026-11-05 |
| [前端 RSA+AES 混合加密登录接口复刻：硬编码公钥下自动化口令爆破](web-generic-auth-hybrid-rsa-aes-login-bruteforce.md) | verified | high | 2026-11-05 |
| [前端 SM2+AES 加密的强制改密接口：断点复现加密函数篡改 userId/userType 重置任意用户（含管理员）密码](web-generic-auth-encrypted-force-change-password-userid-tamper.md) | verified | medium | 2026-11-16 |
| [前端 x25519+AES-GCM 挑战应答登录加密复刻：execjs 加载原 JS，每轮取新 challenge 自动化口令爆破](web-generic-auth-x25519-aes-gcm-challenge-login-bruteforce.md) | verified | medium | 2026-11-10 |
| [前端加密流量测试：中间人替换 JS 固定随机 AES 密钥并用 autoDecoder 解密](web-generic-auth-frontend-js-random-key-fixation-autodecoder.md) | verified | high | 2026-11-05 |
| [前端接口发现 + 未授权 API 批量枚举：FindSomething 提取 JS 接口、Intruder 遍历控制器、HAE 标记身份证/手机号并分页导出全量用户 PII](web-generic-auth-js-api-discovery-unauth-pii-mass-export.md) | verified | medium | 2026-11-08 |
| [前端注释泄露 OAuth 客户端凭证 + 注册接口 ownerId 直通 roleId：注册 SYSTEM 管理员并取得高权限 Token](web-generic-auth-oauth-commented-js-client-secret-register-ownerid-admin.md) | verified | high | 2026-11-05 |
| [前端源码里的 mp4/pdf 直链未做鉴权：未登录直接下载付费/受限视频与文档](web-generic-auth-frontend-media-direct-url-plain-download.md) | verified | high | 2026-11-08 |
| [前端硬编码编辑/发布口令：查看 JS 即绕过客户端写权限闸门](web-generic-auth-frontend-hardcoded-edit-password-gate.md) | verified | medium | 2026-11-05 |
| [前端跳转登录页不等于鉴权：保留 index.html 读 index.js，UserEdit 路由 key 参数未授权遍历用户资料并枚举后台账号](web-generic-auth-frontend-js-key-param-userinfo-unauth.md) | verified | high | 2026-11-20 |
| [加密 datas 接口报错泄露必填字段：换入其他接口密文触发 validation.required（_exceptionFieldName: Type/No），构造完整明文 JSON 直接绕过前端加密](web-generic-auth-encrypted-datas-swap-validation-error-field-name-plaintext-json-bypass.md) | verified | medium | 2026-12-19 |
| [加密 ID 参数越权：用未加密的修改页把明文 id 自动转换成密文，批量枚举查看他人预约信息](web-generic-auth-encrypted-id-edit-page-reencrypt-oracle-idor.md) | verified | high | 2026-11-18 |
| [华夏ERP LogCostFilter 用 contains 判断 /doc.html 白名单，路径穿越与静态后缀绕过未授权](web-generic-auth-xiahuia-erp-logcostfilter-contains-path-bypass.md) | verified | high | 2026-11-05 |
| [单例 Controller 共用 JSONObject 跨请求泄露：未认证接口返回已认证请求写入的 token](web-java-shared-jsonobject-cross-request-token-leak.md) | verified | medium | 2026-11-13 |
| [单图上传式人脸活体绕过：证件照替换背景后 Base64 提交通过 1:1 认证](web-generic-auth-face-liveness-background-replace-base64.md) | verified | medium | 2026-11-05 |
| [同一资源接口不同 HTTP 方法鉴权不一致：未授权 DELETE/PUT 下架/上线资源](web-generic-auth-resource-api-method-authorization-inconsistency.md) | verified | medium | 2026-11-07 |
| [同厂商通用系统固定 KEYDATA 登录令牌跨实例复用：专家入口抓包得到 key 即可登录其它部署](web-generic-auth-vendor-fixed-keydata-token-cross-instance-login.md) | verified | medium | 2026-11-08 |
| [同系统多端登录防护不一致：Web 端 RSA 动态密文+验证码，App API 仅 MD5(口令)+无验证码，抓包哈希解密接管管理员](web-generic-auth-multi-front-rsa-web-md5-app-api.md) | verified | high | 2026-11-20 |
| [后台 SPA 打包 JS（backend.js）一股脑加载暴露全部 API 清单：正则提取接口链接 + 脚本遍历找缺权限校验的未授权接口，再挖信息泄露 / text/html XSS / SQL 注入](web-generic-auth-spa-js-bundle-api-list-unauth-enumeration.md) | verified | medium | 2026-12-22 |
| [后台仅校验登录不校验角色：低权账号直接访问 /admin/users/ 列表与赋权页，把自己提为管理员](web-generic-auth-admin-users-role-grant-missing-role-check.md) | verified | medium | 2026-11-17 |
| [后台控制器把删除等危险操作放在鉴权代码之前：未登录请求先执行 unlink，随后才被 302 到登录页](web-generic-auth-dangerous-operation-before-auth-check-unauth-delete.md) | verified | high | 2026-12-14 |
| [后台登录口：响应长度差异枚举用户名 + 验证码可沿用 + admin 账号不锁号 → top10000 与单位拼音组合字典爆破](web-generic-auth-login-username-enum-response-length-captcha-reuse-admin-no-lockout-bruteforce.md) | verified | medium | 2026-12-17 |
| [后台管理入口 login_toManage.do 只校验 loginId：有效用户名配任意密码后手动访问即获管理员权限](web-generic-auth-backend-entry-loginid-only-check.md) | verified | medium | 2026-11-18 |
| [后台路由用客户端 X-User-Role 头加硬编码 X-Secret 判定管理员：任意登录用户伪造头即可越权](web-generic-auth-admin-role-header-hardcoded-secret.md) | verified | high | 2026-12-10 |
| [响应体替换值让客户端原生签名：不还原算法篡改签名保护的参数](web-generic-auth-response-poisoning-native-resign.md) | verified | low | 2026-11-18 |
| [响应包 JS 客户端鉴权可篡改：延长 getUserInfo 定时器绕过登出进入后台](web-generic-auth-response-js-client-check-tamper.md) | verified | medium | 2026-11-07 |
| [图形验证码 OCR + 用户名枚举：ddddocr 与 Burp captcha-killer 爆破管理员口令](web-generic-auth-captcha-ocr-username-enum-bruteforce.md) | verified | high | 2026-11-05 |
| [图形验证码内容由请求参数决定：tranVerificationCode.do 的 recAccount 被当作验证码内容，传 recAccount=1234 图片就显示 1234，自选验证码通过校验](web-generic-auth-captcha-content-controlled-by-recaccount-param.md) | verified | high | 2026-12-17 |
| [图形验证码只在前端 JS 生成与校验：后端不比对，删除验证码参数或禁用 JavaScript 后直接登录爆破](web-generic-auth-captcha-client-side-only-validation-bruteforce.md) | verified | high | 2026-11-14 |
| [图形验证码图片响应体末尾附加 JSON：image/jpeg 响应文末 JSON 的 captcha 字段直接泄露验证码答案，登录图形验证码形同虚设](web-generic-auth-captcha-answer-appended-json-tail-response.md) | verified | high | 2026-12-17 |
| [图形验证码复用：绑定 ID（verifyId/uuid）由客户端固定或直接使用独立验证码链接，校验后不作废，重放登录包爆破口令](web-generic-auth-captcha-binding-id-client-controlled-replay.md) | verified | medium | 2026-12-13 |
| [图形验证码由前端本地生成、其值参与 key=MD5(硬编码salt+ts+手机号+验证码) 签名：提取 salt 后离线伪造任意验证码通过校验](web-generic-auth-client-generated-captcha-md5-key-signature-forge.md) | verified | high | 2026-11-10 |
| [图形验证码答案以 MD5 存进 Cookie（base64 包 md5#时间戳#Max-Age#再 base64(md5(答案))）：6 位纯数字可在线 MD5 反查还原，绕过图形验证码限制短信请求](web-generic-auth-captcha-cookie-md5-token-online-lookup.md) | verified | high | 2026-12-17 |
| [图形验证码答案在发送验证码响应中明文回显：验证码形同虚设](web-generic-auth-image-captcha-answer-response-echo.md) | verified | high | 2026-11-08 |
| [在线教育平台笔记/评论删除接口只凭全站自增 id：不校验资源归属，改 id 即可水平越权删除他人内容并遍历清空](web-generic-auth-education-note-comment-delete-idor-global-id.md) | verified | high | 2026-11-11 |
| [培训平台 courseId 遍历：低权账号枚举课程并获取课件下载地址](web-generic-auth-course-id-enumeration-courseware-url.md) | verified | medium | 2026-11-05 |
| [堡垒机登录前端 3DES-CBC 加密逆向与滑块参数伪造](web-generic-auth-bastion-frontend-3des-login-forgery.md) | verified | high | 2026-11-05 |
| [多会话权限矩阵与 LeakScore 四维评分自动化越权检测](web-generic-auth-multi-session-matrix-leakscore.md) | verified | medium | 2026-11-04 |
| [多步数字锁前端校验绕过：调用暴露的 validateCode() 取答案并直接提交 step3](web-generic-auth-digital-lock-client-validate-step-skip.md) | verified | medium | 2026-11-07 |
| [多租户头缺失被当作超管：删 X-Access-Token 绕过 tenant_id 隔离跨租户越权](web-generic-auth-multitenant-tenant-header-missing-superadmin.md) | verified | high | 2026-11-05 |
| [多租户系统 Cookie 单位编号/队伍编号未绑定会话：遍历 dw_id/yh_dm 跨校越权并修改密码](web-generic-auth-cookie-tenant-unit-idor-password-change.md) | verified | high | 2026-11-08 |
| [多身份系统的「选择身份」步骤把身份主键 id 放在前端参数里，改这个 id 即以任意用户（含管理员）身份进入系统](web-generic-auth-identity-selection-id-idor-any-user-login.md) | verified | medium | 2026-11-08 |
| [子域接管 + 密码管理器按子域自动填充：在被劫持子域放置仿冒登录表单，收割主域保存的账号密码](web-generic-auth-password-manager-subdomain-autofill-credential-theft.md) | verified | medium | 2026-12-20 |
| [学生 Token 调用教师课程名单接口：lesson_id 自增遍历批量泄露学籍](web-generic-auth-teacher-roster-api-student-token-lesson-enumeration.md) | verified | high | 2026-11-05 |
| [客户端 nonce + 无密钥 SHA1 签名可复现，绕过防重放伪造请求](web-generic-auth-client-nonce-weak-sha1-signature-forgery.md) | verified | high | 2026-11-05 |
| [客户端角色标识参数篡改：把 menuRole/roleNo/userId 换成管理员角色值直接进入后台](web-generic-auth-role-identifier-param-tamper-admin-backend.md) | verified | medium | 2026-11-18 |
| [密保找回接口回显密保答案与 MD5 密码哈希：登录包以哈希替换密码直接登录](web-generic-auth-password-recovery-answer-md5-hash-login.md) | verified | high | 2026-11-18 |
| [密保问题弱设计：学号/幸运数字可猜且无尝试限制，重置任意账号](web-generic-auth-weak-security-question-reset.md) | verified | high | 2026-11-05 |
| [密保问题答案来自目标公开生平资料：从维基百科等 OSINT 收集母姓、母校、爱好等答案通过账户找回](web-generic-auth-security-question-osint-public-biography-reset.md) | verified | medium | 2026-12-17 |
| [密码保存接口只凭邮箱+新密码直接改密：无邮件确认、令牌不绑定账号，枚举有效邮箱即可重置任意账号并登录后台](web-generic-auth-savepassword-email-newpassword-unverified-reset.md) | verified | high | 2026-11-18 |
| [密码参数传 JSON 数组绕过登录频次限制：一次请求校验多个候选口令](web-generic-auth-password-array-bypass-rate-limit.md) | verified | high | 2026-11-12 |
| [密码找回 codesign/id 可预测且未绑定用户：用注册接口获取任意数值的站点加密值，重置任意账号密码](web-generic-auth-password-reset-codesign-id-predictable-encryption-oracle.md) | verified | high | 2026-11-11 |
| [密码找回仅凭用户名+邮箱即重置为 rand(10000,99999) 随机口令：9 万空间结合验证码复用爆破接管账号](web-generic-auth-password-reset-rand-smallspace-captcha-reuse-bruteforce.md) | verified | medium | 2026-12-13 |
| [密码找回多步流程把进度放在客户端：把请求里的 step 直接改成最后一步（如 4）跳过短信/邮箱校验，并篡改 USERNAME_COOKIE（可能 base64）指到受害者，即可改他人密码](web-generic-auth-password-reset-step-param-final-skip-username-cookie.md) | verified | low | 2026-11-09 |
| [密码找回最后一步的 KEY 参数多次测试不变（用户相关标识），同一 KEY 又出现在移动 APP 登录请求中：组合两处即可按用户名重置任意用户密码](web-generic-auth-password-reset-static-key-mobile-login-reuse-ato.md) | verified | medium | 2026-12-22 |
| [密码找回短信码默认 null + send_flag 跨流程复用：重开找回流程后用字面量 null 重置任意账号密码](web-generic-auth-password-reset-sms-null-code-sendflag-reuse.md) | verified | medium | 2026-11-20 |
| [密码逐字符比较缺长度校验：任意前缀（甚至空串/单字符命中首字符）即通过登录](web-generic-auth-password-prefix-length-unchecked.md) | verified | high | 2026-12-10 |
| [密码重置 Host 头子域校验绕过：Host: attacker.com?.target.com 让校验通过而链接域名解析到攻击者](web-generic-auth-password-reset-host-subdomain-validation-question-mark-bypass.md) | verified | medium | 2026-11-22 |
| [密码重置 token 经 Set-Cookie 回显 + 客户端 user_token 参数受信：任意用户改密接管](web-generic-auth-reset-token-setcookie-leak-user-token-param.md) | verified | high | 2026-11-08 |
| [密码重置只比较 hash 低 12 位：枚举 4096 个旧密码后三字节接管 admin](web-generic-auth-password-reset-hash-low12-bruteforce.md) | verified | high | 2026-11-06 |
| [密码重置的新密码由当前 GMT 时间字符串的 SHA1 前 20 位派生（再 MD5 存库）：重置页底部回显同格式时间，按时间算出 20 位口令即可登录](web-generic-auth-password-reset-new-password-time-string-sha1-md5.md) | verified | high | 2026-12-20 |
| [密码重置链接 Host 头注入：X-Forwarded-Host 窃取重置 token](web-generic-auth-password-reset-host-header-poisoning.md) | verified | high | 2026-11-05 |
| [密码重置链接的 token 是「Unix 时间戳的 MD5」：发信后按秒级时间窗枚举 token，即可为任意账号构造出可用的重置链接](web-generic-auth-password-reset-token-unix-timestamp-md5-bruteforce.md) | verified | medium | 2026-11-09 |
| [密码重置页第三方社交链接经 Referer 泄露含 token 的重置 URL：第三方日志即可拿到重置凭证](web-generic-auth-password-reset-referer-token-leak.md) | verified | medium | 2026-11-17 |
| [密码重置：篡改验证码响应 + 复用发码请求中的 sid 重置管理员密码](web-generic-auth-password-reset-response-tamper-sid-reuse.md) | verified | high | 2026-11-07 |
| [小智 ESP32 管理平台：/api/user/update 被白名单放行且不校验旧密码，未授权重置任意账号密码](web-generic-auth-xiaozhi-unauth-user-update-password-reset.md) | verified | high | 2026-11-05 |
| [小智 ESP32 管理平台：Cookie username 直接查询用户并建会话导致任意账号登录](web-generic-auth-xiaozhi-cookie-username-impersonation.md) | verified | high | 2026-11-05 |
| [小智 ESP32 管理平台：拦截器 PUBLIC_PATHS 前缀 /api/user/ 放行导致用户信息未授权泄露](web-generic-auth-xiaozhi-public-paths-user-prefix-unauth-data-exposure.md) | verified | high | 2026-11-05 |
| [小程序 digest 头 = MD5("/路径段/URL+毫秒时间戳") 无密钥：任意 token 下伪造请求遍历用户信息](web-generic-auth-miniprogram-digest-md5-path-timestamp.md) | verified | high | 2026-11-07 |
| [小程序/公众号前端源码泄露 AppID+AppSecret：换 client_credential 接口的 access_token 接管官方接口权限](web-generic-auth-wechat-appid-appsecret-frontend-leak-access-token.md) | verified | medium | 2026-11-09 |
| [小程序本地加密配置 + 固定 AES 密钥：恢复 appKey 后伪造 HMAC 请求签名](web-generic-auth-miniprogram-local-config-signature-forgery.md) | verified | high | 2026-11-05 |
| [小程序票据查询隐藏枚举值：前端仅三种证件类型，payerIdType=4 用学号查身份证](web-generic-auth-miniprogram-bill-hidden-payeridtype-pii.md) | verified | high | 2026-11-05 |
| [小程序签名 = MD5(逐字符排序(AppId+AppSecret+Ticks+Nonce+参数串))：硬编码密钥复刻后任意改参重签](web-generic-auth-miniprogram-md5-charsort-sign-forgery.md) | verified | medium | 2026-11-07 |
| [小程序邀请注册请求可重放：sign+timestamp 只防篡改不防重放，重复领取 7 天 VIP](web-generic-auth-miniprogram-signed-request-replay-vip-reward.md) | verified | high | 2026-11-07 |
| [小程序预约单查询：修改日期区间与 queryType 越权拉取全量用户预约与手机号](web-generic-auth-miniprogram-appointment-daterange-querytype-pii.md) | verified | medium | 2026-11-05 |
| [就诊人信息接口按 patMiCode 顺序枚举：三要素明文越权泄露](web-generic-auth-patient-infocode-idor-pii-enumeration.md) | verified | high | 2026-11-05 |
| [嵌套参数排序序列化 + md5(base) 二次哈希的 sign 复现](web-generic-auth-nested-md5-sign-reverse-forgery.md) | verified | high | 2026-11-05 |
| [工作流越权复制（IDOR）：POST /workflow/copy/{uuid} 走只按 uuid 查询的 getOrThrow 不校验属主/公开状态，普通用户复制他人私有工作流并带走节点 API Key 凭据（GHSA-j74c-6vw9-cr94）](web-generic-auth-workflow-copy-idor-getorthrow-credential-leak.md) | verified | high | 2026-12-25 |
| [工作流越权运行（IDOR）：POST /workflow/run/{uuid} 的 streaming/blocking 入口只查 getByUuid 存在与 is_enable，不校验属主/公开状态，普通用户触发他人私有工作流并凭 SSE 读取内网响应（GHSA-37vf-4wcr-pfjx）](web-generic-auth-workflow-run-idor-getbyuuid-execution-output-leak.md) | verified | high | 2026-12-25 |
| [带验证码登录口：OCR 识别验证码枚举账号并用用户名=口令批量登录](web-generic-auth-captcha-ocr-username-enumeration-same-password.md) | verified | medium | 2026-11-05 |
| [帮助文档泄露账号格式与默认口令：CAS 登录 base64 密码 Pitchfork 爆破绕过前端锁定](web-generic-auth-default-password-account-format-cas-bruteforce.md) | verified | high | 2026-11-07 |
| [常见 CMS 管理员口令哈希格式与破解：DedeCMS 20 位截断 MD5、PHPCMS v9 md5(md5($pass).$salt)、Discuz password:salt 带盐还原](web-generic-auth-cms-admin-hash-format-crack.md) | verified | medium | 2026-12-22 |
| [幕布 换绑手机号缺少原手机号验证：send_bind_phone_code 向新手机发码 + bind_phone 仅凭新码即可绑定，配合无 Token 的 GET CSRF 可接管账号](web-generic-auth-phone-bind-without-old-phone-verify-csrf-takeover.md) | verified | high | 2026-12-16 |
| [开发调试接口 /dev/Reset 未授权重置管理员密码为 admin/admin](web-generic-auth-dev-reset-admin-password-default.md) | verified | high | 2026-11-05 |
| [开放签 sys/user/getAllUsers 与 userInfo 缺权限注解：任意登录用户越权枚举/查看用户信息](web-generic-auth-kaifangqian-user-controller-missing-permission.md) | verified | high | 2026-11-07 |
| [待审批账号经密码重置设密后直接登录：密码重置与登录链路均未校验激活/审批状态，绕过注册审批](web-generic-auth-pending-approval-password-reset-login-bypass.md) | verified | medium | 2026-12-14 |
| [微信 AppSecret 泄露被 IP 白名单挡住（40164）时：以 40164 判定凭据有效，再横向小程序 getConfig 接口取另一组未设白名单的 AppID/AppSecret 换 token](web-generic-auth-wechat-appsecret-40164-oracle-miniprogram-config-pivot.md) | verified | medium | 2026-12-13 |
| [微信公众号直饮水充值平台 binddevice 接口信任客户端 deviceid/deviceno/oaoriginalid：无归属校验的任意设备绑定/改绑 IDOR](web-generic-auth-device-bind-client-deviceid-deviceno-oaoriginalid-idor.md) | verified | medium | 2026-12-16 |
| [微信小程序手机号登录：SessionKey 泄露 + encryptedData 重加密导致任意手机号账号接管](web-generic-auth-wechat-miniprogram-sessionkey-encrypteddata-takeover.md) | verified | medium | 2026-11-05 |
| [微信小程序硬编码 Hawk 凭据：伪造 Authorization 头枚举用户信息](web-generic-auth-miniprogram-hardcoded-hawk-authorization-forgery.md) | verified | medium | 2026-11-05 |
| [微信绑定 getBingUrl?id 不校验归属：换目标教师 ID 取绑定二维码，扫码接管他人账号](web-generic-auth-wechat-bind-url-idor-account-takeover.md) | verified | high | 2026-11-07 |
| [忘记密码 4 位 OTP 无尝试限制：爆破 check-otp 直接重置任意账号密码](web-generic-auth-otp-bruteforce-password-reset-ato.md) | verified | high | 2026-11-15 |
| [忘记密码发码请求 phone 参数篡改：验证码改发攻击者手机后重置受害者账户密码](web-generic-auth-password-reset-sms-phone-swap-account-takeover.md) | verified | high | 2026-11-17 |
| [忘记密码回显枚举有效手机号，再按「锁定阈值内 + 高频口令优先」的策略撞库，5 次锁定之前命中弱口令](web-generic-auth-forgot-password-enum-lockout-aware-weakpass-brute.md) | verified | medium | 2026-11-08 |
| [忘记密码手机号未绑定校验缺失：用攻击者手机号接收验证码重置任意账号](web-generic-auth-password-reset-unbound-phone-any-phone.md) | verified | medium | 2026-11-05 |
| [忘记密码的 6 位 OTP 由「当前分钟数」确定性推导：本地复刻同一算法规避 104 校验，重置任意已存在用户口令（CVE-2024-9554）](web-generic-auth-otp-derived-from-current-minute-deterministic-reset.md) | verified | medium | 2026-11-08 |
| [忘记密码重置任意学号：篡改 failure→success 进入重置页后，发送短信被拒导致服务端验证码未生成（默认 null），提交 checkCode=null 即成功](web-generic-auth-password-reset-null-code-never-generated.md) | verified | high | 2026-11-21 |
| [手机号绑定接口信任 username 参数：把任意账号绑到攻击者手机，再走忘记密码重置接管](web-generic-auth-phone-bind-username-parameter-account-takeover.md) | verified | high | 2026-11-14 |
| [找回密码 sendEmail.do 收件邮箱取自请求参数 customer.email、registerId 与提交手机号存入当前会话：任意账号密码重置](web-generic-auth-password-reset-sendemail-email-param-session-registerid.md) | verified | medium | 2026-12-21 |
| [找回密码「验证方式不可用」可零验证重置密保问题，流程直接跳到改密步骤重置任意账号密码](web-generic-auth-password-reset-auth-method-unavailable-reset-question-bypass.md) | verified | high | 2026-11-11 |
| [找回密码任意用户重置：篡改查询响应码推进流程、发码接口回显验证码、userIds 未绑定身份](web-generic-auth-password-reset-response-code-echo-userid-takeover.md) | verified | high | 2026-11-15 |
| [找回密码发码接口响应体回显短信验证码：配合用户名遍历手机号回显，任意已知用户（含管理员）密码重置](web-generic-auth-password-reset-sms-code-step1-response-echo.md) | verified | high | 2026-11-20 |
| [找回密码多步流程的密文回显解密 oracle：把上一响应密文字段塞进验证身份接口的回显参数位，响应 JS 返回明文，配合用户名爆破批量解密用户信息](web-generic-auth-forgot-password-ciphertext-echo-plaintext-decrypt-oracle.md) | verified | medium | 2026-12-19 |
| [找回密码密保校验参数置空绕过并明文回显原密码：只知用户名即可拿到管理员口令](web-generic-auth-password-recovery-blank-security-answer-plaintext.md) | verified | medium | 2026-11-17 |
| [找回密码把账号密码发到请求里提交的手机号：不回查库内绑定手机，用 SQL 注入（' or '1'='1）绕过用户名+手机号匹配校验，密码短信发到攻击者手机接管账号](web-generic-auth-forgot-password-client-phone-sqli-send-password.md) | verified | medium | 2026-12-22 |
| [找回密码接口 codeNum 参数可控：短信验证码被缩短为 1 位，10 种组合即可重置任意用户密码](web-generic-auth-sms-code-length-param-one-digit-reset.md) | verified | medium | 2026-11-17 |
| [招聘平台报名表/准考证打印页按 userId 取数：改路径 ID 水平越权，未授权读他人身份证等 PII](web-generic-auth-recruitment-print-userid-idor-pii.md) | verified | high | 2026-11-14 |
| [招聘平台简历页面脱敏但下载文件含完整 PII：企业账号批量获取学生手机号与身份信息](web-generic-auth-resume-download-unmasked-pii-leak.md) | verified | high | 2026-11-07 |
| [拦截器只在 AJAX 请求时校验登录：省略 X-Requested-With 头即绕过认证（flink-streaming-platform-web 添加用户）](web-generic-auth-ajax-header-only-interceptor-bypass.md) | verified | high | 2026-11-10 |
| [拦截器只验登录不验角色：学生会话重放教师接口实现垂直越权](web-generic-auth-missing-function-level-role-check.md) | verified | high | 2026-11-05 |
| [拦截器用 startsWith 放行 /admin/login，/admin/login/../ 跳出到后台删除接口](web-generic-auth-interceptor-login-prefix-dotdot-bypass.md) | verified | high | 2026-11-05 |
| [挑战码+双重 MD5 登录加密的 JSRPC 爆破：Sekiro action 内先取 captcha 再算 hex_md5(captcha+hex_md5(pwd))，Yakit 双请求序列提取密文批量登录](web-generic-auth-captcha-double-md5-jsrpc-yakit-login-bruteforce.md) | verified | high | 2026-11-10 |
| [接口粒度权限校验不一致：替换路径段 queryById 为 list 绕过鉴权批量拉取 PII](web-generic-auth-endpoint-granularity-unauth-list-bulk-pii.md) | verified | high | 2026-11-08 |
| [控制数据库后登录后台：从 Spring datasource 配置取凭据、按已知哈希格式改写 admin 密码，并改 config 表关闭 Google 2FA 后恢复原值](web-generic-auth-database-admin-password-hash-reset-2fa-disable.md) | verified | high | 2026-11-11 |
| [撞库前先「洗库」：用找回密码等非登录弱接口批量验证泄露凭据，再撞登录入口](web-generic-auth-credential-washing-weak-endpoint-then-stuffing.md) | verified | medium | 2026-12-22 |
| [支付密码设置多步流程只认第一步校验的 Cookie 身份（mssc_sid）：未设密码的 A 账户走流程，第一步把 mssc_sid 换成受害者 B 的值，第二步仍用 A 自己的会话提交即改掉 B 的支付密码](web-generic-auth-payment-password-setup-cookie-sid-swap.md) | verified | medium | 2026-12-18 |
| [支付网关结算表单的 KEY 参数就是签名密钥：按网关文档规则重算校验值且与系统返回一致，可伪造任意金额的合法支付链接](web-generic-auth-payment-gateway-key-param-signature-forge-arbitrary-amount.md) | verified | medium | 2026-12-22 |
| [改密接口旧密码校验仅在前端 AJAX：直接提交 savepwd/newpassword 绕过旧密码校验修改密码](web-generic-auth-password-change-frontend-old-password.md) | verified | high | 2026-11-14 |
| [教学 API getTeachers 按姓名返回教师完整资料：任意登录用户可枚举手机号/openid，删参数取全量](web-generic-auth-getteachers-teacher-phone-openid-enumeration.md) | verified | medium | 2026-11-08 |
| [教学系统多入口路径拼接越权：专家通道会话访问账号管理，添加管理员并重置 admin 密码](web-generic-auth-edu-expert-channel-path-concat-admin-takeover.md) | verified | medium | 2026-11-07 |
| [教育系统动态表单字段 ID 越权：篡改 field7186/triFieldid_181 遍历 10 万+ 学生身份证与学号](web-generic-auth-form-field-id-idor-pii-enumeration.md) | verified | high | 2026-11-06 |
| [新翔OA checklogin 仅判断五个 Cookie 存在且非空：伪造 id/loginname/jueseid/danweiid/quanxian=1 直接进入后台](web-generic-auth-xinxiang-oa-cookie-existence-login-bypass.md) | verified | high | 2026-11-11 |
| [无签名 Cookie 作为身份凭证导致后台登录伪造（admin_keys=2）](web-generic-auth-unsigned-cookie-admin-keys.md) | verified | high | 2026-11-05 |
| [无认证 IDOR 三端点链：账号存在性枚举 → 代理商联系方式 → 游戏角色画像](web-generic-auth-unauth-idor-account-agent-contact-role-chain.md) | verified | high | 2026-11-05 |
| [明文响应改卡号触发前端 RSA 重加密越权：篡改「我的账户」返回包 cardNO，前端把篡改值加密进「账户详情」请求，水平越权查他人账户](web-generic-auth-plaintext-response-tamper-cardno-frontend-reencrypt-idor.md) | verified | medium | 2026-12-19 |
| [普通用户查看网页源码：HTML 注释里残留管理员功能链接，服务端未鉴权，普通用户可直接访问造成垂直越权](web-generic-auth-html-comment-admin-function-link-missing-authz-vertical.md) | verified | medium | 2026-12-22 |
| [智慧云教育平台 /student/exam 考试记录查询：DTO 的 studentId 由客户端传入且未与会话绑定](web-generic-auth-education-exam-studentid-dto-idor.md) | verified | medium | 2026-11-07 |
| [服务端下发密钥/代签接口不等于安全：前端加密登录的密钥、签名与防重放均可复现](web-generic-auth-server-key-sign-oracle-replay-reproducible.md) | verified | high | 2026-11-07 |
| [服务端信任 X-Forwarded-For 做 IP 白名单校验时伪造请求头绕过登录限制](web-generic-auth-xforwarded-for-ip-whitelist-bypass.md) | verified | high | 2026-11-08 |
| [服务端信任客户端可离线复算的请求签名与硬编码 JWT，可伪造管理员特权 API 请求](web-generic-auth-client-recomputable-signature-forge.md) | verified | medium | 2026-11-08 |
| [未安装的 Zenphoto 安装向导暴露 + 已知数据库凭据：用 dbuser/dbpassword 完成 1.4.10 安装并自设管理员，后台启用 elFinder 插件上传 PHP shell](web-generic-auth-zenphoto-uninstalled-install-wizard-db-credential-admin-upload.md) | verified | medium | 2026-12-18 |
| [未授权 GET create 接口：报错“项目名称不能为空”暴露必填字段，补 name 参数即创建业务对象](web-generic-auth-unauth-get-create-endpoint-error-param.md) | verified | high | 2026-11-08 |
| [未授权 getTokenById 接口按 userId 签发 token 导致管理员账户接管](web-generic-auth-gettokenbyid-userid-token-issuance.md) | verified | high | 2026-11-05 |
| [未授权 PowerConfig.aspx 权限配置页：给学生组开启后台登录权限，配合默认学籍号口令进后台传 ashx Getshell](web-generic-auth-powerconfig-aspx-unauth-permission-grant-ashx-getshell.md) | verified | high | 2026-11-17 |
| [未授权 type 分发 Servlet 按参数返回全量用户表与明文口令](web-generic-auth-type-dispatch-unauth-data-exposure.md) | verified | high | 2026-11-04 |
| [未授权业务接口预置 session 鉴权属性：先访问 /index2 写入 user，再访问只判属性非空的 /index1 即放行](web-generic-auth-session-attribute-prefill-public-endpoint-bypass.md) | verified | high | 2026-11-13 |
| [未授权字典批量接口 + dm 全集拼接：一次拉取所有字典创建者身份证](web-generic-auth-unauth-dict-batch-dms-admin-idcard-leak.md) | verified | high | 2026-11-09 |
| [未授权岗位员工接口 + 账号 IDOR：遍历岗位/账号 ID 泄露 Acc_Pw 与鉴权 CheckUID](web-generic-auth-unauth-position-employee-api-checkuid-leak.md) | verified | high | 2026-11-07 |
| [未授权用户创建接口导致创建账号并登录后台](web-generic-auth-unauth-user-create-admin-takeover.md) | verified | high | 2026-11-05 |
| [未授权白名单接口代写 Redis 会话键：可控会话字段拼接出 login_session_<suffix> 通过 check_sid 鉴权，添加管理员后借终端管理命令下发执行任意程序](web-generic-auth-whitelist-endpoint-redis-session-key-injection-admin-rce.md) | verified | high | 2026-12-13 |
| [未登录可调 checkUserIdPassWord 接口按 accountId 返回 TAccounts 全字段：任意用户明文账号密码与密保答案读取](web-generic-auth-unauth-checkuseridpassword-account-plaintext-password.md) | verified | high | 2026-12-16 |
| [未登录可调的 getindexchart 接口按账号存在性返回不同 errCode/errmsg 与首页数据：账号名枚举 oracle](web-generic-auth-unauth-getindexchart-account-existence-enumeration.md) | verified | high | 2026-12-16 |
| [未登录直达后台页并从其 JS 路由表枚举未授权接口：后台用户列表泄露管理员账号手机号、重置密码接管](web-generic-auth-js-unauth-backend-admin-reset-ato.md) | verified | medium | 2026-11-15 |
| [本地网络限定功能外打链：SSRF 用 0.0.0.0 代 localhost 登录并触发 CSS 注入，外带 csrf（=会话 Cookie）伪造本地会话后访问本地上传，再以伪装图片触发 Ghostscript RCE](web-generic-auth-ssrf-localhost-login-css-csrf-session-cookie.md) | verified | high | 2026-12-20 |
| [机修报告链接自增 report_id 水平越权：替换 ID 读取他人维修报告、邮箱与电话](web-generic-auth-bola-mechanic-report-sequential-id.md) | verified | high | 2026-11-15 |
| [权限更新接口禁改 roleId=1 被小数形式绕过："1.0"/"1.2" 通过校验、下游按数值截断落成管理员角色](web-generic-auth-roleid-decimal-string-bypass.md) | verified | low | 2026-12-13 |
| [极致CMS release 更新文章只按 id 定位、未校验 member_id：用户改包把任意文章改为自己的（接管/下架/改内容）](web-generic-auth-jizhicms-release-article-idor-takeover.md) | verified | high | 2026-11-22 |
| [极致CMS 用户端资料/投稿未做字段白名单：userinfo 提交 jifen 即可改自己积分，release 提交 ishot/istop/istuijian 直接改文章属性](web-generic-auth-jizhicms-userinfo-release-mass-assignment.md) | verified | high | 2026-11-22 |
| [极致CMS 验证码接口可控 session 键名：把验证码写进 member 键，isset($_SESSION[member]) 即判定前台会员已登录](web-generic-auth-jizhicms-captcha-session-key-name-member-bypass.md) | verified | medium | 2026-11-16 |
| [某 PHP 项目管理应用权限控制逻辑漏洞：较低权限的「高层管理」用户组拥有用户管理权限，创建/编辑用户时 group/groups 参数被直接写入用户组关联表，可把用户组改成管理员组（group_id=1）实现垂直提权](web-generic-auth-pm-app-user-group-assign-admin-escalation.md) | verified | medium | 2026-12-22 |
| [某 WordPress 表单插件 AJAX 预览动作未鉴权评估任意简码：POST admin-ajax.php action=frm_forms_preview 的 after_html/before_html 进入 do_shortcode，可触发其它插件短代码的服务端代码执行或数据读取](web-generic-auth-wordpress-form-plugin-unauth-preview-shortcode-eval.md) | verified | medium | 2026-12-22 |
| [某 WordPress 表单插件 formresults 短代码未授权读取表单提交记录：经 frm_forms_preview 的 after_html=[formresults id=N] 直接返回全部表单响应（联系方式等敏感数据）](web-generic-auth-wordpress-form-plugin-formresults-unauth-record-read.md) | verified | medium | 2026-12-22 |
| [某社保代缴平台参保信息填写页 fillinfomation 凭 employee_id 定位参保人且不校验归属：已登录注册用户遍历 employee_id 越权查看他人姓名、身份证号、手机号与社保状态](web-generic-auth-social-insurance-employee-id-traversal-idor-pii.md) | verified | medium | 2026-12-21 |
| [某社区论坛系统用户中心接口的 input 加密授权串不绑定 action：头像上传流程抓到的 authcode 改 a=delete 重放，调用内部删号接口删除 uid 对应账户](web-generic-auth-internal-api-authcode-action-swap-account-delete.md) | verified | high | 2026-12-21 |
| [校园获奖申报平台以 id 参数直查记录：viewPage/edit/delete 均无归属校验，可越权读改删他人申报](web-generic-auth-school-award-id-param-idor-crud.md) | verified | high | 2026-11-14 |
| [模块入口的「无权限」只由响应里的状态码决定：把返回包 code 从 1 改成 0 即渲染出受限页面](web-generic-auth-module-permission-code-response-tamper.md) | verified | medium | 2026-11-08 |
| [汉王e脸通 globalToken/recoToken 可逆加密伪造：仅校验分段格式与时间戳即可获得 admin 会话](web-generic-auth-hanvon-eface-globaltoken-recotoken-forgery.md) | verified | high | 2026-11-07 |
| [汉王e脸通 Spring 拦截器白名单 contains + `..;/` 路径归一化绕过：未登录访问后台接口](web-generic-auth-hanvon-eface-whitelist-contains-semicolon-path-bypass.md) | verified | high | 2026-11-07 |
| [泛微 e-cology 10 前台认证绕过：appThirdLogin 任意用户名无密码创建 TGT + generateEteamsId 换取会话](web-generic-auth-weaver-ecology10-appthirdlogin-eteamsid-bypass.md) | verified | medium | 2026-11-07 |
| [泛微 e-cology 前台登录绕过：DWR 读取 security.key + AES 伪造 mToken + ImgFileDownload 换取 ecology_JSessionid](web-generic-auth-weaver-ecology-mobilemode-token-chain-login-bypass.md) | verified | high | 2026-11-07 |
| [泛微 e9 鉴权与参数过滤绕过：路径含 login 即判已登录，xssList 正则点号通配跳过 HTMLFilter](web-generic-auth-weaver-e9-islogin-xsslist-regex-bypass.md) | verified | high | 2026-11-05 |
| [泛微 EC9 VerifyGDLogin.jsp 用已知/默认 AES 密钥加密用户 ID 直接登录：加密 para2 即得 sysadmin 会话](web-generic-auth-weaver-ecology9-verifygdlogin-aes-userid-any-login.md) | verified | high | 2026-11-13 |
| [泛微云桥 e-Bridge（JFinalFilter）授权绕过：URI 含 '.' 跳过 ActionHandler 过滤链 + GlobalHandler 后缀黑名单 URL 编码绕过，未授权读取 log/sql 并触达 /wxclient 上传接口](web-generic-auth-weaver-ebridge-jfinal-uri-dot-urlencode-file-read.md) | verified | high | 2026-12-10 |
| [注册后 6 位数字激活码无速率限制：每次 GET 抓 hidden token 后对 activate.php 遍历 000000-999999 爆破激活账号](web-generic-auth-registration-activation-code-six-digit-bruteforce.md) | verified | high | 2026-12-20 |
| [注册密钥由 HTTP_HOST + 硬编码盐的 MD5 派生：拿到源码即可算出 allkey 绕过邀请注册](web-generic-auth-registration-key-host-md5-hardcoded-salt.md) | verified | high | 2026-11-10 |
| [注册接口对已存在用户名仍下发该用户会话 Cookie：用公开用户名（榜单/常见管理员名）调 register 即拿到 REVEL_SESSION 直接登录接管账号](web-generic-auth-register-existing-user-session-cookie-takeover.md) | verified | medium | 2026-12-16 |
| [注册用户名检测接口枚举已注册用户：checkusername 对存在/可用返回不同 HTML 与长度，Burp Intruder 批量判定](web-generic-auth-registration-username-check-endpoint-enumeration.md) | verified | high | 2026-12-14 |
| [注册短信验证码错误响应回显：校验失败时返回真实验证码，任意手机号注册](web-generic-auth-sms-code-error-response-echo-registration.md) | verified | high | 2026-11-18 |
| [注册验证码形同虚设：固定 yzm 值与客户端校验标记 yzm2=yes 可重复提交，只改 username 即批量注册账号](web-generic-auth-registration-captcha-fixed-value-batch-register.md) | verified | high | 2026-12-14 |
| [注销不销毁服务端会话：退出登录后原会话 Cookie 仍可访问已认证页面](web-generic-auth-logout-session-not-invalidated.md) | verified | high | 2026-11-14 |
| [浏览器采集器 + mitmproxy 离线生成前端 JS 加密密文字典：pyppeteer 模拟明文输入供 Burp 高速登录爆破](web-generic-auth-frontend-js-encrypt-dict-collector-bruteforce.md) | verified | high | 2026-11-20 |
| [滑块验证码乱序背景图还原与缺口定位：按 CSS background-position 切片拼回完整图，再逐像素比对求缺口横坐标](web-generic-auth-slider-captcha-scrambled-bg-slice-rebuild-pixel-diff-gap.md) | verified | high | 2026-12-22 |
| [滑块验证码前端加密协议逆向：ECDH 三密钥 + HKDF + AES-GCM 复刻与批量注册绕过](web-generic-auth-slider-captcha-ecdh-aes-gcm-protocol-bypass.md) | verified | high | 2026-11-05 |
| [滑块验证码行为轨迹风控绕过：按缺口距离索引重放人工采集的成功拖动轨迹，避免合成轨迹被判为机器](web-generic-auth-slider-captcha-recorded-human-track-replay-bypass.md) | verified | medium | 2026-12-22 |
| [用友 NC65 PortalLoginFilter 鉴权绕过：pageId 魔法值与 ESCAPE_URL 子串匹配](web-generic-auth-yonyou-nc65-portalloginfilter-bypass.md) | verified | high | 2026-11-05 |
| [用户信息接口数字 ID 被汉字逐位替代（U+4E10–U+4E19 对应 0–9）：URL 解码还原后遍历越权批量读取用户信息](web-generic-auth-idor-chinese-codepoint-digit-id-enumeration.md) | verified | medium | 2026-11-11 |
| [用户信息接口既无鉴权又回明文口令：遍历 id/拼接用户即可批量拉取全站账号、密码与手机号](web-generic-auth-user-api-plaintext-password-phone-enumeration.md) | verified | low | 2026-11-08 |
| [用户创建 API 的 role 字段批量赋值：普通用户自助创建管理员账号](web-generic-auth-user-create-role-mass-assignment-admin.md) | verified | high | 2026-12-14 |
| [用户删除后 Redis 缓存的 JWT 未撤销：已删除账号仍可登录查询交易数据](web-generic-auth-deleted-user-cached-jwt-still-login.md) | verified | medium | 2026-11-07 |
| [用户名枚举侧信道：响应时间差异与账号锁定 oracle](web-generic-auth-username-enumeration-timing-lockout.md) | verified | medium | 2026-11-05 |
| [用户详情接口 IDOR 泄露 auth 参数（十六进制用户 ID）→ PATCH /api/users/{id} 同时篡改 userid 与 auth 重置受害者密码](web-generic-auth-idor-user-detail-auth-param-patch-password-takeover.md) | verified | medium | 2026-12-17 |
| [用户详情接口以 JWT sub 为主键且不校验归属：改 sub 遍历批量拉取用户 PII（手机号/邮箱/生日）](web-generic-auth-jwt-sub-user-info-idor-enumeration.md) | verified | high | 2026-11-12 |
| [登录 SQL 直接拼接 + MyBatis `${_parameter}` 全语句替换：UNION 伪造 z_user 行通过密码校验并拿到登录会话](web-generic-auth-mybatis-dollar-param-login-union-session-bypass.md) | verified | high | 2026-12-10 |
| [登录 token 仅为队伍名 MD5（无盐）：按 md5(队名) 改写 cookie 或本地存储 loginInfo 的 team/token 即可冒充任意团队登录，读取其实例 SSH 凭据](web-generic-auth-team-name-md5-login-token-forge.md) | verified | medium | 2026-12-15 |
| [登录口令前端 MD5 加固定前后缀：断点跟栈逆出常量，Python 批量加密字典后 Intruder 爆破](web-generic-auth-frontend-md5-affix-login-dict-encrypt-bruteforce.md) | verified | high | 2026-12-13 |
| [登录名 NUL 字节绕过 2FA（CVE-2026-155682）：策略路径按原样 admin+NUL 查库 0 行判未启用 2FA，凭据路径 str_replace 去 NUL 后以 admin 验密码](web-generic-auth-nul-byte-login-name-2fa-policy-credential-mismatch.md) | verified | high | 2026-12-25 |
| [登录后 2FA 仅前端跳转：直接访问受保护路由绕过二次验证](web-generic-auth-2fa-first-factor-direct-dashboard-bypass.md) | verified | high | 2026-11-07 |
| [登录后改密接口越权：username 可控导致修改他人密码](web-generic-auth-authenticated-change-password-idor.md) | verified | high | 2026-11-05 |
| [登录响应篡改解锁管理员功能：SilverLight 客户端按响应 USERTYPE 渲染菜单，WCF 后端管理接口不做角色校验](web-generic-auth-login-response-usertype-tamper-missing-server-authz.md) | verified | high | 2026-11-16 |
| [登录失败重试泄露防篡改用户标识：有效用户名 + 错误密码首次不回显 hidUserId，第二次提交时动态生成并随请求回显（可获取任意用户的签名 hidUserId）](web-generic-auth-login-retry-tamperproof-userid-leak.md) | verified | medium | 2026-12-20 |
| [登录拦截器凭证为空直接放行 + SecurityConfig 路由未覆盖：匿名遍历 userId 获取全站用户资料](web-generic-auth-null-ticket-skip-interceptor-userid-enumeration.md) | verified | high | 2026-11-08 |
| [登录接口只校验手机号存在、不校验密码：任意字符串登录任意已知账号](web-generic-auth-login-phone-any-password.md) | verified | medium | 2026-11-05 |
| [登录查询缺括号：WHERE A OR B AND C AND D 中 OR 分支单独成立，已知用户名+任意密码通过认证（参数化也防不住）](web-generic-auth-login-query-or-and-precedence-missing-parens.md) | verified | high | 2026-12-14 |
| [登录校验同时要求 upper()==大写 且 lower()!=小写：用 Unicode 长 s「ſ」让两个条件同时成立](web-generic-auth-unicode-casefold-login-upper-lower-conflict.md) | verified | high | 2026-11-09 |
| [登录爆破的响应判读与 Payload 变换：过滤差异、Base64/MD5/前缀与动态时间戳](web-generic-auth-login-bruteforce-response-payload.md) | verified | high | 2026-11-05 |
| [登录用户按 uid 重置任意用户密码（硬编码默认口令）](web-generic-auth-uid-resetpwd-hardcoded-default-password.md) | verified | high | 2026-11-05 |
| [登录请求 username 参数替换为 expert：保留原验证码直接以专家角色进入后台](web-generic-auth-login-username-swap-expert-role-bypass.md) | verified | low | 2026-11-08 |
| [登录过滤器按 getRequestURI 取扩展名匹配静态资源白名单：接口后接 ;.png 分号路径参数绕过登录](web-generic-auth-login-filter-extension-whitelist-semicolon-bypass.md) | verified | high | 2026-12-11 |
| [登录重定向接口按 username 签发会话：改 username=admin 获取管理员 Session](web-generic-auth-redirect-username-session-issuance.md) | verified | high | 2026-11-06 |
| [登录错误文案差异导致用户名枚举（不存在该用户 vs 用户名或密码错误）](web-generic-auth-error-message-username-enumeration.md) | verified | high | 2026-11-05 |
| [登录限速/封禁绕过：丢弃会话 Cookie 与伪造 X-Forwarded-For](web-generic-auth-login-rate-limit-bypass-cookie-xff.md) | verified | high | 2026-11-05 |
| [登录页预填管理员口令：把 password 输入框改成 text 或读 value 直接取明文](web-generic-auth-login-page-prefilled-password-type-unmask.md) | verified | medium | 2026-11-08 |
| [短信发送接口的可控链接参数（如 DOWNLOAD_URL）被篡改：借官方号码与签名下发钓鱼/木马下载链接](web-generic-auth-sms-content-download-url-parameter-phishing.md) | verified | medium | 2026-11-22 |
| [短信接口用 type 参数决定是否校验图形验证码：改 type=0 并删除 validCode 直接发短信](web-generic-auth-sms-captcha-type-param-validcode-removal-bypass.md) | verified | high | 2026-11-08 |
| [短信接口频率限制绕过：手机号双写、参数重复、编码、重放与 XFF](web-generic-auth-sms-bombing-rate-limit-bypass.md) | verified | high | 2026-11-06 |
| [短信登录校验用 md5(手机号+6位验证码) 且响应回显哈希：离线爆破 100 万空间任意用户登录](web-generic-auth-sms-code-md5-hash-response-offline-bruteforce.md) | verified | high | 2026-11-07 |
| [短信登录验证码未绑定手机号：替换/双写 phone 参数复用自己的验证码登录任意账号](web-generic-auth-sms-login-code-not-bound-phone-parameter-tamper.md) | verified | medium | 2026-11-07 |
| [短信验证码在响应包/跳转 URL 中回显：任意手机号直接登录](web-generic-auth-sms-code-echo-response-arbitrary-login.md) | verified | high | 2026-11-05 |
| [短信验证码多号码同发同码：逆向 sign 后自动化请求导致任意用户登录](web-generic-auth-sms-code-multi-number-shared-arbitrary-login.md) | verified | medium | 2026-11-05 |
| [短信验证码字段置空绕过校验：注册/登录同接口按手机号签发 token，任意用户注册与接管](web-generic-auth-sms-code-empty-field-arbitrary-register-login.md) | verified | high | 2026-11-07 |
| [短信验证码接口 applicantChange 参数组合绕过存在性校验：任意手机号注册并登录电子签章后台](web-generic-auth-applicantchange-pin-sms-bypass-registration.md) | verified | high | 2026-11-05 |
| [短信验证码未绑定手机号（提交阶段换号）：自己号码收码后替换目标手机号，任意注册与任意密码重置](web-generic-auth-sms-code-not-bound-phone-register-reset-swap.md) | verified | high | 2026-11-18 |
| [短信验证码生成阶段可预测：连续递增、重启复用与种子取手机号](web-generic-auth-sms-otp-generation-predictable-sequence-restart-seed.md) | verified | high | 2026-11-07 |
| [短信验证码登录 4 位码无失败次数限制：爆破验证码登录任意手机号账户](web-generic-auth-sms-login-4digit-code-bruteforce-account-takeover.md) | verified | medium | 2026-11-08 |
| [硬编码 BIP 对接凭据 + orgId 未授权泄露导致任意建号登录](web-generic-auth-hardcoded-bip-cred-orgid-user-create.md) | verified | high | 2026-11-05 |
| [社区帖子接口收割车辆 GUID 再打车辆定位接口：BOLA 读取他人车辆位置与车主姓名](web-generic-auth-bola-public-feed-vehicle-guid-location-read.md) | verified | high | 2026-11-15 |
| [禅道 15.x 前台：tutorial-wizard 跳板调 user-todo，t=json 泄露管理员 md5 哈希并直接登录](web-generic-auth-zentao-15x-wizard-todo-json-md5-login.md) | verified | high | 2026-11-13 |
| [禅道 16.0–17.4 programPriv waterfall 白名单越权：伪造会话即可无权限操作 project/bug/doc/repo 全部模块](web-generic-auth-zentao-programpriv-waterfall-modules-bypass.md) | verified | high | 2026-11-13 |
| [禅道 17.0–17.4 EndResponseException 被捕获后继续执行：deny 不退出导致鉴权失效、未授权模块照常运行](web-generic-auth-zentao-endresponse-exception-deny-continue.md) | verified | high | 2026-11-13 |
| [禅道 doc/uploadDocs 标记 @access public：反射路由绕过登录未授权创建文档/上传附件](web-generic-auth-zentao-doc-uploaddocs-access-public-unauth.md) | verified | medium | 2026-12-13 |
| [禅道 file::delete 缺少 checkPriv 对象权限校验：改 fileID 删除他人评论附件](web-generic-auth-zentao-file-delete-idor.md) | verified | high | 2026-11-05 |
| [禅道 QVD-2024-15263 认证绕过：testcase deny 写入 session user，加 HTTP_X_REQUESTED_WITH 参数通过 API 鉴权并创建管理员](web-generic-auth-zentao-qvd-2024-15263-testcase-deny-session-user-bypass.md) | verified | high | 2026-11-09 |
| [私有文档以不可猜子域名作唯一访问控制：证书透明日志枚举子域直接读取秘密](web-generic-auth-secret-subdomain-ct-log-enumeration.md) | verified | high | 2026-12-10 |
| [科研管理系统 /business/oa/download.download 未授权按 id 遍历下载科研文档](web-generic-auth-research-mgmt-oa-download-id-unauth-file-download.md) | verified | high | 2026-11-15 |
| [移动端 person/permission 接口按 userId 越权查询：遍历泄露师生 PII 与人脸信息](web-generic-auth-mobile-person-permission-userid-idor-pii.md) | verified | high | 2026-11-05 |
| [移动端人脸照片更新接口按请求体 id 越权：替换他人生物特征照片](web-generic-auth-face-photo-update-body-id-idor.md) | verified | high | 2026-11-05 |
| [移动端接口参数枚举 + 身份证 PII 越权查询：从参数缺失报错到手机号遍历](web-generic-auth-api-param-fuzz-idcard-pii-enumeration.md) | verified | medium | 2026-11-06 |
| [移动端登录接口复用令牌续期：任意 Userid + 任意 Token 绑定接管账户](web-generic-auth-login-header-userid-token-binding-takeover.md) | verified | high | 2026-11-05 |
| [管理员口令为未知加密串时用普通账号密文移植登录后台：把已知口令的密文写入管理员记录](web-generic-auth-admin-password-ciphertext-transplant.md) | verified | high | 2026-12-14 |
| [管理门户权限标志客户端可控：admin 参数 / Cookie / Session 值置 1 直接进入后台](web-generic-auth-admin-flag-client-parameter-cookie-session.md) | verified | medium | 2026-11-14 |
| [组织缩写 + 123456 默认管理员口令：用学校/企业名称生成字典猜解后台](web-generic-auth-org-abbreviation-default-password-guess.md) | verified | medium | 2026-11-05 |
| [统一异常处理掩盖的未授权用户信息接口泄露 default_password：默认密码直接登录管理员后台](web-generic-auth-unauth-userinfo-default-password.md) | verified | medium | 2026-11-09 |
| [统一认证跳转子应用的 SSO ticket 直接使用学号/工号：篡改 ticket 冒充教师进入 OA](web-generic-auth-sso-ticket-raw-employee-id-swap.md) | verified | medium | 2026-11-13 |
| [统一账号跨子域设计不一致：主域注册做了手机号短信频控，另一子域首次登录的验证码发送接口未做频控，可换子域短信轰炸](web-generic-auth-sms-otp-no-rate-limit-subdomain-first-login.md) | verified | medium | 2026-12-15 |
| [统一身份认证忘记密码：篡改响应包 success/statusCode 绕过短信验证码重置管理员密码](web-generic-auth-password-reset-response-tampering-sms-bypass.md) | verified | high | 2026-11-05 |
| [聊天用户信息接口按 imId 越权：遍历获取服务者真实手机号与 userId](web-generic-auth-imid-userinfo-mobile-pii-enumeration.md) | verified | high | 2026-11-07 |
| [计费系统卡密导出路由 /rate/{id}/cardgroupexport 无登录校验：未授权按 id 下载含卡号/卡密码的 xlsx](web-generic-auth-unauth-cardgroupexport-card-password-xlsx.md) | verified | medium | 2026-12-16 |
| [订单评价接口按 orderId 越权：只校验服务状态不校验订单归属，可评价他人订单](web-generic-auth-order-comment-idor-missing-ownership.md) | verified | high | 2026-11-07 |
| [认证日志接口泄露合法 userId 后枚举用户详情：绕过按 ID 归属的访问限制](web-generic-auth-authlog-userid-enumeration-authz-bypass.md) | verified | high | 2026-11-05 |
| [详情 key 与团队 teamId 数值参数水平越权：遍历读取他人业务数据与全部团队信息](web-generic-auth-detail-key-and-teamid-idor-enumeration.md) | verified | high | 2026-11-16 |
| [读取 PHP session 文件劫持管理员会话：枚举会话目录 sess_* 文件，把会话 ID 填入 PHPSESSID/SECUREPHPSESSID 直接登录后台](web-generic-auth-php-session-file-read-hijack-admin.md) | verified | high | 2026-11-13 |
| [课程详情/评论接口只凭 ID 返回内容：未校验报名与教师审批状态导致未授权访问与评论](web-generic-auth-course-task-object-state-missing-authz.md) | verified | high | 2026-11-05 |
| [调试配置泄露管理员凭据 + 隐藏条目状态越权发布：/debug/config.json 到 review-flow/transition](web-generic-auth-debug-config-credential-leak-hidden-resource-transition.md) | verified | high | 2026-11-06 |
| [账户别名/手机号修改接口 AcccountUpdate.do 的 JSON 体重复 PayeeId（HPP）：在自己 PayeeId 后再附受害者 PayeeId，服务端取后者处理，越权改他人别名与手机号](web-generic-auth-hpp-json-duplicate-payeeid-alias-phone-idor.md) | verified | high | 2026-12-18 |
| [资料更新接口按客户端 id 越权改他人邮箱 → 邮箱找回密码 → 账号接管](web-generic-auth-profile-update-idor-email-change-reset-takeover.md) | verified | high | 2026-11-21 |
| [越权探测中的查询条件失效：参数制空、通配符 %/* 与类型混淆导致全量返回](web-generic-auth-idor-empty-wildcard-type-query-collapse.md) | verified | medium | 2026-11-07 |
| [越权测试中还原参数编码混淆：_key 的 Base64 前导字符与尾部 Jn 噪声剥离后改写业务 ID 并回填](web-generic-auth-obfuscated-key-param-base64-noise-strip-idor.md) | verified | medium | 2026-12-09 |
| [身份关系校验空值绕过：rm 传非己角色返回 302，置空 rm= 后校验被跳过并正常返回数据](web-generic-auth-identity-check-empty-rm-param-bypass.md) | verified | medium | 2026-11-18 |
| [转账接口信任客户端 fromAccountId：水平越权扣划任意账户余额购买高价商品](web-generic-auth-transfer-fromaccount-idor-balance-theft.md) | verified | medium | 2026-11-07 |
| [迎新报名系统通知书/缴费票据仅凭 xsid 顺序号查询：未登录即遍历他人身份证与缴费信息](web-generic-auth-edu-registration-notice-xsid-idor-enumeration.md) | verified | high | 2026-11-08 |
| [迎新系统重置密码固定为身份证后 6 位：学号与身份证可由公开名单和社工补全](web-generic-auth-freshman-reset-id-last6-public-pii.md) | verified | high | 2026-11-05 |
| [逐字符比较 + 匹配即 sleep 的密码校验：响应时延侧信道逐位恢复密码](web-generic-auth-per-char-sleep-timing-password-oracle.md) | verified | medium | 2026-11-07 |
| [通天星 CMSV6 /xz_center/list 未授权分页查询：sessionUserId 为空时跳过 create_id 归属过滤，返回全量 XzCenter 记录](web-generic-auth-cmsv6-xzcenter-list-unauth.md) | verified | medium | 2026-11-08 |
| [通天星 CMSV6 StandardLoginAction_getAllUser 未授权账号枚举：json=null 直接返回全部用户](web-generic-auth-cmsv6-standardlogin-getalluser-unauth.md) | verified | low | 2026-11-08 |
| [通达OA logincheck_code.php 直接信任 POST UID：自助获取 CODEUID 后为任意用户（UID=1 即 admin）签发登录会话](web-generic-auth-tongda-oa-logincheck-code-uid-arbitrary-login.md) | verified | high | 2026-11-22 |
| [通达OA 第二处前台任意用户登录：未鉴权 login_code_scan.php 用可控 type/uid 写入 CODE_INFO_PC 缓存，login_code_check.php 据此签发任意用户会话](web-generic-auth-tongda-oa-login-code-scan-check-uid-cache-arbitrary-login.md) | verified | medium | 2026-12-13 |
| [邮件配置明文凭据泄露：接管高权邮箱后读取密码重置邮件，接管应用管理员](web-generic-auth-mail-config-credential-reset-email-takeover.md) | verified | medium | 2026-11-16 |
| [邮箱改回原值后历史映射未清除：用曾经绑定过的邮箱走密码重置即可永久接管账号](web-generic-auth-email-change-revert-stale-mapping-reset-takeover.md) | verified | medium | 2026-12-17 |
| [重复/遗留控制器接口越权：单数 addRole 受限、复数 addRoles 可直接授予超管角色](web-generic-auth-duplicate-controller-addroles-vertical-escalation.md) | verified | high | 2026-11-09 |
| [鉴权 Filter 判断 getServletPath() 含 "/login.action" 且放行 `*.upload`：/login.action.upload 绕过鉴权进受保护上传 Servlet](web-generic-auth-servletpath-contains-login-action-star-upload-bypass.md) | verified | high | 2026-11-08 |
| [隐藏接口只比对某个请求头的字面值：把 UA 或 X-Requested-With 改成目标期望的字符串即可越过 403](web-generic-auth-header-value-equality-sole-access-gate.md) | verified | high | 2026-11-08 |
| [静态验证码图片池绕过：全量取回图片建 md5→答案映射表，按当前图片 md5 查表作答](web-generic-auth-static-captcha-image-pool-md5-lookup.md) | verified | medium | 2026-12-15 |
| [页面脱敏≠接口脱敏：订单查询页手机号打码，但刷新抓 common 接口响应可读到原始号码](web-generic-auth-order-query-common-api-unmasked-phone.md) | verified | medium | 2026-11-13 |
| [页面访问令牌混用越权：用 Page Token 替换用户 OAuth 令牌并篡改 sender_fbid，冒充页面管理员向任意用户发媒体消息](web-generic-auth-page-token-sender-fbid-impersonate-admin-message.md) | verified | high | 2026-12-16 |
| [预约系统信任客户端 loginid：改相邻自增 ID 即替他人预约（水平越权）](web-generic-auth-bathroom-booking-loginid-idor.md) | verified | high | 2026-11-21 |
| [验证码只在请求生成接口时刷新：一次获取后复用同一 Session 验证码爆破口令](web-generic-auth-captcha-client-refresh-session-reuse.md) | verified | medium | 2026-11-07 |
| [验证码可绕过：字符集/尺寸由请求参数控制、万能码 8888/0000、不销毁重用与图片地址暴露](web-generic-auth-captcha-parameter-controlled-universal-code.md) | verified | medium | 2026-11-13 |
| [验证码未销毁但后置 `md5(值 + captcha) == token` 逐次变化使其不可复用；登录只校验密码字段+验证码、不校验用户名 → 固定弱口令（123456）反向遍历用户名枚举弱口令账户](web-generic-auth-captcha-unset-but-hash-token-nonreuse-weak-password-username-enum.md) | verified | medium | 2026-12-16 |
| [验证码校验失败仅提示不阻断（缺 exit/return、else 分支把 checkFlag 设成 true）：后续用户名/密码比对照常执行，填任意非空验证码即可绕过](web-generic-auth-captcha-failure-not-enforced-missing-exit-checkflag-bug.md) | verified | high | 2026-12-16 |
| [黑名单只拒绝原样大写账号名，但查找前先 toUpperCase：用小写变体绕过登录](web-generic-auth-exact-uppercase-blacklist-normalized-lookup-bypass.md) | verified | high | 2026-11-16 |
| [默认权限项 authSource=0/level=3 被纳入权限集合：/userGrid/0 命中导致越权读取全部用户](web-generic-auth-default-link-permission-zero-id-authz-bypass.md) | verified | high | 2026-11-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
