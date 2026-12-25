# Cookie 与会话

## 这层是什么

Cookie 解析、身份伪造、会话固定与签名缺失。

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
| [.NET AES 认证 Cookie 密钥由固定前缀 + X-Forwarded-For 客户端 IP 派生：默认密钥下伪造 Weiyum 管理员 JSON Cookie 接管后台](web-generic-auth-cookie-dotnet-aes-xff-ip-key-admin-forgery.md) | verified | high | 2026-11-20 |
| [AES-CBC 加密 JSON 会话：按 base64 字符位爆破翻转 admin 字段（JSON 类型错误作 oracle）](web-generic-auth-cookie-json-session-base64-char-bruteforce-admin-flag.md) | draft | medium | 2026-11-08 |
| [ASP.NET 明文 userinfo Cookie 直接承载 userid 与 roles：改 userid=1、roles=administrators 即得管理员](web-generic-auth-cookie-aspnet-userinfo-userid-roles-plaintext-forgery.md) | verified | high | 2026-12-14 |
| [Base64 Cookie 身份伪造导致未授权文件上传](web-generic-auth-cookie-base64-identity-forgery.md) | draft | high | 2026-11-04 |
| [Base64(JSON) 会话 Cookie 的 MAC 绕过：PHP 松散比较下把 MAC 设为整数 0（0 == '<md5 hex>' 恒真），改 Admin=True 提权](web-generic-auth-cookie-php-json-mac-int-zero-loose-compare-admin.md) | verified | high | 2026-12-20 |
| [Bot XSS 下 Cookie Jar 溢出驱逐 httpOnly cookie：植入 authorization 值被服务端会话写回洗白为 admin，绕过双 cookie 分离鉴权](web-generic-auth-cookie-jar-overflow-httponly-plant-wash-admin.md) | verified | medium | 2026-12-13 |
| [Cartalyst Sentinel 原生 Cookie json_decode 类型失控叠加 MySQL 隐式转换绕过认证](web-generic-auth-sentinel-cookie-jsondecode-mysql-auth-bypass.md) | verified | high | 2026-11-05 |
| [CatfishCMS checkUser 记住我自动登录校验可绕过：全局 cookie_user_p=md5(time()) 可猜解且注销不清除，伪造 user_p Cookie 绕过验证码爆破任意用户密码](web-generic-auth-cookie-catfishcms-checkuser-md5-time-user-p-password-oracle.md) | verified | high | 2026-12-16 |
| [CodeIgniter 2.1.4 及以前未装 Mcrypt 时 ci_session 用 mt_rand+XOR 弱加密：已知明文结构离线破解密钥，伪造任意会话并注入对象](web-generic-auth-cookie-codeigniter-ci2-xor-session-key-recovery.md) | verified | medium | 2026-12-21 |
| [CodeIgniter 加密 session cookie 伪造：已知配置密钥重加密注入自定义 permission 字段，经 session 表 user_data 写回被业务合并为越权权限](web-generic-auth-cookie-codeigniter-encrypted-session-forge-permission-injection.md) | verified | medium | 2026-11-17 |
| [Cookie UID 是 md5(小整数)：Burp Intruder 对 0-999 取 md5 替换 UID 爆破，命中响应头 Set-Cookie 返回 FLAG](web-generic-auth-cookie-uid-md5-small-int-bruteforce.md) | verified | medium | 2026-12-17 |
| [Cookie UserName 明文决定查询对象：改 Cookie 为他人用户名，用户中心表单回显其真实姓名/电话/邮箱](web-generic-auth-cookie-username-plaintext-userinfo-idor.md) | verified | high | 2026-12-14 |
| [Cookie 中 PHP 序列化对象未签名可篡改 isAdmin 字段实现越权](web-generic-auth-cookie-serialized-object-isadmin-forgery.md) | verified | high | 2026-11-08 |
| [Cookie 八进制转义 \073 解码成分号：绕过 user.lower()=='adm;n' 校验并写入 admin session](web-generic-auth-cookie-octal-escape-semicolon-check-bypass.md) | verified | high | 2026-11-08 |
| [Cookie 数字用户 ID（N_ID）可篡改：GET /player? 返回 JSON 用户资料，Burp Intruder 枚举可遍历海量用户 name/email](web-generic-auth-cookie-numeric-user-id-tamper-profile-idor.md) | verified | medium | 2026-12-18 |
| [Cookie 签名伪造：逐字符独立哈希（每字符 16 位 hex 摘要可拼接）用随机用户名 Set-Cookie 作 oracle 集齐字符伪造 admin 会话](web-generic-auth-cookie-per-byte-hash-splice-admin-forge.md) | verified | medium | 2026-12-19 |
| [CSRF 隐藏域值等于会话 Cookie（CGISESSID）：泄露 csrf 即得会话 ID，改写 Cookie 即可冒用已登录会话](web-generic-auth-csrf-equals-session-id-cookie-impersonation.md) | verified | medium | 2026-12-20 |
| [DedeCMS dede_fieldshash 泄露 md5(cfg_cookie_encode)：MD5 长度扩展伪造 DedeUserID Cookie，plus/ 入口绕过 XSSClean 空字节过滤实现任意用户越权](web-generic-auth-cookie-dedecms-fieldshash-md5-length-extension-cookie-forge.md) | verified | high | 2026-12-21 |
| [DedeCMS 会员 index.php 把 uid 写进 last_vid Cookie 泄露 md5(cfg_cookie_encode+uid)：伪造 DedeUserID__ckMd5 任意用户登录](web-generic-auth-cookie-dedecms-member-index-uid-md5-oracle.md) | verified | high | 2026-11-17 |
| [emlog AUTH_KEY 恢复与签名 Cookie 伪造：登出泄露 AUTH_COOKIE_NAME 反推 mt_rand 种子，username SQL 注入接管后台](web-generic-auth-emlog-authkey-mt-seed-cookie-forgery.md) | verified | high | 2026-12-11 |
| [FastAdmin keeplogin 自动登录 Cookie 可离线伪造：md5(md5(id).md5(keeptime).md5(expiretime).token) + X-Forwarded-For 伪造登录 IP 接管管理员](web-generic-auth-cookie-fastadmin-keeplogin-token-md5-forgery.md) | verified | high | 2026-11-20 |
| [Flask 客户端 session 仅签名不加密：验证码明文写入 session，解码 session cookie 直接读出验证码绕过图形验证](web-generic-auth-cookie-flask-client-session-captcha-plaintext-bypass.md) | verified | high | 2026-12-21 |
| [Interspire Email Marketer < 6.1.6 管理员认证绕过（CVE-2017-14322）：伪造 IEM_CookieLogin（base64 的 PHP 序列化数组，user=1）即可登录后台](web-generic-auth-cookie-interspire-iem-cookielogin-admin-bypass.md) | verified | high | 2026-12-20 |
| [koa-session 会话 cookie 只签名不加密 + keygrip 签名密钥可得：伪造 admin 会话（allow_session_ip_change）过 get_config 401→200，set_config 写 server_code 经 new Function 执行 RCE（HFS 3.0.0–3.2.0）](web-generic-auth-cookie-hfs-koa-session-keygrip-cookie-forge-server-code-rce.md) | draft | high | 2026-12-25 |
| [Laravel Cookie 伪造：加密值未与 cookie 名绑定，任意合法密文可跨 cookie 替换；cookie session 驱动下反序列化 RCE](web-generic-auth-cookie-laravel-name-value-unbound-cookie-forgery-session-deser.md) | verified | medium | 2026-11-21 |
| [MyBlog 硬编码 AES 盐值记住我 Cookie 伪造接管后台](web-generic-auth-myblog-hardcoded-aes-cookie-forgery.md) | verified | high | 2026-11-05 |
| [PHP 序列化 Cookie 签名伪造链：POST nickname=%s 双重 sprintf 泄漏 eancrykey，以 md5(key.serialize) 伪造序列化登录 Cookie 触发 __destruct file_get_contents 读文件（....// 绕 ../ 过滤、长度 18 约束）](web-generic-auth-cookie-php-serialize-md5-sprintf-key-leak-destruct-file-read.md) | verified | medium | 2026-12-16 |
| [PHP 序列化文件名数组 Cookie 任意文件读取：改 Cookie 数组元素为 index.php 或 ../../flag.php，服务端把文件内容 base64 塞进 data:image 回显](web-generic-auth-cookie-php-serialize-filename-array-file-read.md) | verified | high | 2026-12-20 |
| [PHP 序列化认证 Cookie 的签名只是 md5(id.username) 无分隔符拼接、不含密钥：登录普通账号看样例 cookie 即可自算，改 id=1、name=admin 并重算 md5("1admin") 伪造 admin 会话](web-generic-auth-cookie-php-serialize-md5-id-username-sign-forge.md) | verified | high | 2026-12-20 |
| [PHPCMS v9.6.0 管理员 Cookie 伪造进后台：SQL 注入读 v9_session 的 PHPSESSID + 复用加密 siteid 密文伪造 userid Cookie 过 check_admin](web-generic-auth-phpcms-admin-session-cookie-forge.md) | verified | medium | 2026-12-15 |
| [setcookie_function 验签 = md5(value.COOKKEY)：kss_manager 形如 id,username,md5(password),linecode，COOKKEY 硬编码在 _config.php；SQLi 读到口令 md5 即可伪造管理员 cookie（无需明文），linecode 填 efefefef 绕过挤下线校验](web-generic-auth-cookie-md5-password-cookkey-ver-forge.md) | verified | high | 2026-12-20 |
| [vCenter SAML Cookie 伪造：从 data.mdb 提取 IdP/信任证书，离线签发 VSPHERE-UI-JSESSIONID 管理员会话](web-java-component-vcenter-saml-data-mdb-cert-cookie-forgery.md) | verified | high | 2026-11-08 |
| [前端 JS 泄露 AES key/iv 的加密身份 Cookie 伪造：解密改 role/权限位与用户名重加密，业务只验 token 不验完整性导致越权与 XSS](web-generic-auth-cookie-frontend-aes-key-cookie-forge-role-escalation.md) | verified | high | 2026-11-21 |
| [前端 login.js 里把 SessionToken 与固定字面值比较：直接设置 Cookie 为 statusOrCookie 进入 /admin 并读取 SSH 私钥](web-generic-auth-cookie-js-value-literal-sessiontoken-admin.md) | verified | medium | 2026-11-08 |
| [加密 Cookie 的 CBC 位翻转：改 IV 控制首块明文，role=guest 伪造为 role=admin](web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery.md) | verified | high | 2026-11-06 |
| [加密 Cookie 的 Padding Oracle 伪造：PadBuster 必带 PHPSESSID 保持同一会话（否则解出乱码），解出 base64 JSON 后改 role=admin 再 -plaintext 加密回填](web-generic-auth-cookie-padding-oracle-padbuster-session-role-forge.md) | verified | high | 2026-12-20 |
| [同名不同 path 的双会话 Cookie 混淆：浏览器先发路径更具体的同名 Cookie、PHP $_COOKIE 只取第一个，path=/my/ 的 Cookie 让 /my/ 走攻击者会话而其它路径仍用受害者会话](web-generic-auth-cookie-path-scoped-same-name-session-confusion.md) | verified | high | 2026-12-16 |
| [后台登录仅凭 cookieUsername 明文 Cookie，拼接他站成功响应绕过登录](web-generic-auth-cookie-login-response-splice-username-cookie.md) | verified | medium | 2026-11-05 |
| [后台鉴权直接拿 Cookie 里的账号与口令哈希比对数据库：验证码形同虚设与密文重放登入](web-generic-auth-mkcms-cookie-credential-db-compare.md) | verified | high | 2026-11-16 |
| [在线客服平台按请求参数 adminid/uid 签发身份 Cookie：自注册后遍历参数接管坐席账号](web-generic-auth-cookie-customer-service-adminid-uid-issuance.md) | verified | low | 2026-11-16 |
| [子域接管后为父域设 Cookie（Domain=父域）：种下已知会话 Cookie，配合会话固定并利用同名 Cookie 按 age 排序顶置 HttpOnly 会话](web-generic-auth-cookie-subdomain-takeover-parent-domain-cookie-plant.md) | verified | medium | 2026-12-20 |
| [泄露的签名密钥可离线伪造 PHP 序列化认证 Cookie 越权访问开发者功能](web-generic-auth-cookie-php-serialized-signature-forge.md) | verified | high | 2026-11-08 |
| [浏览器 Cookie 导出/导入重放：Cookie-Editor 导入 OWA 会话绕过登录，Chromium Cookie 库完整性校验 vs Firefox 明文注入](web-generic-auth-browser-cookie-import-outlook-owa-replay.md) | verified | high | 2026-11-10 |
| [源码泄露对称密钥的加密会话令牌伪造：解密改 user/level（或 userid）后重加密通过管理员校验](web-generic-auth-encrypted-session-token-source-key-forge.md) | verified | high | 2026-12-10 |
| [熊海CMS 后台 checklogin 仅判断 Cookie user 是否为空：设置 user=任意值即可绕过登录进入后台](web-generic-auth-xhcms-cookie-user-nonempty-admin-bypass.md) | verified | high | 2026-11-16 |
| [狂雨CMS 前台认证 Cookie 的 data_auth_sign 不含密钥：篡改 uid 重算 sha1 签名接管任意账户](web-generic-auth-kyxscms-cookie-data-auth-sign-forgery.md) | verified | high | 2026-11-16 |
| [硬编码 DES 密钥与弱结构校验导致 ERP 会话伪造](web-generic-auth-hardcoded-des-session-forgery.md) | verified | high | 2026-11-04 |
| [科迈 RAS 4.0 Cookie 认证绕过：设置 RAS_Admin_UserInfo_UserName=admin 即可以管理员身份访问后台](web-generic-auth-cookie-comexe-ras-admin-cookie-auth-bypass.md) | verified | high | 2026-11-17 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
