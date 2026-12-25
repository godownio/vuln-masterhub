# CTF Web

## 这层是什么

Web 题型技巧与绕过。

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
| [.git 泄露旧提交调试密钥：伪造 HS256 auditor JWT + HMAC 签名调用内部审计接口](ctf-web-git-history-debug-secret-jwt-hmac-audit.md) | verified | high | 2026-11-06 |
| [AI 引擎 raw 协议透传 + 弱派生 admin token + NCM Type=5 命令注入（validate_hook 前缀 ../ 绕过）](ctf-web-raw-socket-admin-token-ncm-command-injection.md) | verified | high | 2026-11-06 |
| [Apache 隐藏模块后门：info.php 的 Loaded Modules 暴露非标准模块，下载 .so 逆向出 Referer 头 Base64 解码后 popen 的命令通道](ctf-web-apache-hidden-module-referer-base64-popen-backdoor.md) | verified | high | 2026-12-15 |
| [ast.parse(**request.json) 可控 filename：把语法错误行号对齐到 secret.py 的 flag 行，用 traceback 带出源码](ctf-web-python-ast-parse-kwargs-filename-traceback-leak.md) | verified | high | 2026-12-11 |
| [AWD 从访问日志收割对手的不死马：弱 MD5 反查口令后批量跨队复用偷 flag](ctf-web-awd-harvest-reuse-opponent-webshell.md) | verified | high | 2026-12-14 |
| [AWD 全站 PHP 文件感染：遍历 webroot 给每个 .php 头部 prepend MD5 门禁后门，删单文件不影响其余](ctf-web-awd-php-webroot-mass-infect-md5-backdoor.md) | verified | medium | 2026-12-14 |
| [AWD 同构靶机共享密钥批量打法：一份 Shiro rememberMe Cookie（或固定口令）打全场收 flag](ctf-web-awd-shared-secret-batch-replay.md) | verified | medium | 2026-11-09 |
| [AWD 同构靶机默认 SSH 口令批量登录改密抢占：一次登录后保持同一 SSH 会话循环取 flag，改密不断线（重登才会失败）](ctf-web-awd-ssh-default-cred-batch-chpass-session-keep.md) | verified | medium | 2026-12-22 |
| [AWD 批量种马的防复用门禁：MD5 口令 + User-Agent + IP 白名单三重校验的专属 WebShell](ctf-web-awd-webshell-md5-ua-ip-reuse-gate.md) | verified | high | 2026-11-13 |
| [AWD 批量种马：遍历网段用主办方预置后门 file_put_contents(base64_decode(no_die.php)) 写 .config.php，GET 触发不死马并记录成功主机](ctf-web-awd-preset-backdoor-batch-plant-nodie-ip-sweep.md) | verified | medium | 2026-12-17 |
| [AWD 预置后门首轮抢分：下载 web 目录用 webshell 查杀工具找出并删除本队预留一句话，同时用赛前准备好的脚本按同路径同口令遍历全场批量收首轮 flag（记 firstround_flag.txt）](ctf-web-awd-preset-backdoor-scan-delete-firstround-batch-flag-harvest.md) | verified | low | 2026-12-22 |
| [bot 截屏题：data: URL 的 host 为空串绕过 host/includes 过滤并可自带标签 XSS，再用 iframe top:-1500px + height:10000 把视口外内容移进截屏范围](ctf-web-bot-screenshot-data-url-host-filter-bypass-iframe-negative-top.md) | verified | medium | 2026-12-19 |
| [BSON _bsontype: Symbol 对象伪造绕过正则白名单：校验层 toString 得 [object Object] 通过，js-bson 按 _bsontype 序列化成 Symbol 后后端 toString 得真实表达式](ctf-web-bson-bsontype-symbol-tostring-validation-bypass.md) | verified | medium | 2026-12-15 |
| [Cherry Markdown 代码围栏语言名注入 + file:// 渲染页 iframe 读取本地文件并输出 PDF](ctf-web-cherry-markdown-fence-lang-file-uri-iframe-pdf-exfil.md) | verified | medium | 2026-11-06 |
| [closed shadow DOM 藏 flag：iframe srcdoc 内联 XSS 用 window.find 逐字符搜索影子树，写 top 文档外带](ctf-web-shadow-dom-window-find-char-oracle-exfil.md) | verified | medium | 2026-12-11 |
| [CTF Bot 链：jku 伪造 admin JWT + CSP report-uri 注入 + Nginx CRLF 替换 Cookie 外带 Flag](ctf-web-bot-jku-csp-crlf-cookie-hijack-chain.md) | verified | high | 2026-11-05 |
| [CTF Bot 链：superbot 页面 XSS 打角色受限 debug SQL 注入点，堆叠 UPDATE 提权读 Flag](ctf-web-bot-xss-role-gated-debug-sqli-escalation.md) | verified | high | 2026-11-07 |
| [CTF UTF-7 多义编码绕过字面比较：非 ASCII 段 +AGY-lag 解码后等于 flag，原串却 != flag](ctf-web-utf7-alternate-encoding-compare-bypass.md) | verified | high | 2026-11-14 |
| [CTF 前端 disabled 按钮：删除 disabled 属性或直接构造 POST 即可提交，服务端不校验点击来源](ctf-web-disabled-button-attribute-removal.md) | verified | high | 2026-11-14 |
| [CTF 前端 JS 混淆隐藏参数：HTML 注释定位脚本后用一元加号 NaN 强制转换还原 ('b'+'a'+ +'a'+'a') → banana](ctf-web-js-coercion-hidden-param-banana.md) | verified | high | 2026-11-14 |
| [CTF 前端 range 滑杆被 JS 锁掉目标值：URL 参数、DevTools 直接赋值与改 step 三处绕过](ctf-web-range-slider-value-client-tamper.md) | verified | high | 2026-11-14 |
| [CTF 响应头信息泄露：Set-Cookie 指向 cookie.php，flag 直接藏在 HTTP 响应头](ctf-web-http-response-header-flag-setcookie-hint.md) | verified | high | 2026-11-14 |
| [CTF 字面比较与大写折叠不一致：连字 ﬂ(U+FB02) 大写展开为 FL，ﬂag 同时满足 !=flag 且 upper()==FLAG](ctf-web-unicode-ligature-uppercase-collision.md) | verified | high | 2026-11-14 |
| [CTF 请求头条件题逐项伪造：POST + X-Forwarded-For 127.0.0.1 + 指定 UA + Referer 域名 + Cookie admin=1](ctf-web-http-header-spoof-xff-referer-ua-cookie-admin.md) | verified | high | 2026-12-17 |
| [dig 命令参数注入：type 字段传入 -f/flag 把目标文件当作查询批处理读取](ctf-web-dig-type-argument-injection-f-read-file.md) | verified | medium | 2026-11-10 |
| [ECDSA 零签名伪造 JWT + \uXXXX 绕过关键字过滤 + Thymeleaf 模板覆盖 RCE](ctf-web-ecdsa-zero-signature-jwt-thymeleaf-template-overwrite.md) | verified | high | 2026-11-06 |
| [Elixir BEAM 发布包恢复隐藏路由 + Ecto SQLi 与 FPX CRC16 仿射 oracle 到 RCE](ctf-web-elixir-beam-fpx-crc16-affine-oracle.md) | verified | high | 2026-11-06 |
| [eval 型 shell 字符黑名单下的命令重构：命令替换与 $(<file) 文件内容当命令、${IFS}/Tab 与管道代替空格分号、printf/perl 十六进制与嵌套 eval 生成被禁字符](ctf-web-shell-eval-char-blacklist-expansion-reconstruct.md) | verified | high | 2026-12-13 |
| [Express 查询参数对象化触发 catch：username[toString] 使字符串拼接抛 TypeError，错误分支 sendFile 返回 flag](ctf-web-express-query-param-object-tostring-catch-flag.md) | verified | high | 2026-12-10 |
| [Flask secret_key 泄露后伪造 session：flask-session-cookie-manager 签入 username=admin 与超大 balance 过 1000000 门槛](ctf-web-flask-secret-key-session-cookie-forge-balance.md) | verified | high | 2026-12-19 |
| [Flask 文件读取被 .. 与绝对路径子串检查拦截：/proc/self/maps 摸路径、/proc/self/cwd 符号链接读 app 源码](ctf-web-flask-proc-self-cwd-maps-file-read-symlink.md) | verified | high | 2026-12-19 |
| [Flask 源码题 flag 走环境变量：virtualenv 的 bin/activate 末尾留着被注释的 export 行，变量名与值都是 base64，解码即得](ctf-web-flask-virtualenv-activate-commented-export-base64-flag.md) | verified | medium | 2026-12-17 |
| [Flask 登录用 Twisted nodeprep.prepare 归一化用户名：全角 ＡＤＭＩＮ 经 XMPP stringprep（NFKC+大小写折叠）归成 admin，用全角字符注册即可冒充 admin 身份](ctf-web-nodeprep-fullwidth-unicode-normalize-admin.md) | verified | medium | 2026-12-20 |
| [Flask+Node 多组件链：下载穿越读源码 → KMZ 原型污染激活本地管理接口 → merge 清 WAF → Jinja 语句块 SSTI](ctf-web-flask-node-file-read-prototype-pollution-ssti-chain.md) | verified | high | 2026-11-06 |
| [Go RBAC 权限门控绕过：map 遍历乱序 + 错误分支不重置导致 return 权限累积](ctf-web-go-rbac-map-order-error-reset-bypass.md) | verified | medium | 2026-11-07 |
| [Go server.exe 逆向 + 本地复现签发管理员 JWT：改 SQLite role 复用同一 HS256 密钥](ctf-web-go-server-local-replay-admin-jwt.md) | verified | high | 2026-11-06 |
| [Intigriti 2020-05 XSS 挑战：相对路径覆盖 + //host 开放重定向 + Firefox .%2E 尾点不被规范化，把相对 widgets.js 劫持到攻击者域执行同源 JS](ctf-web-relative-script-path-override-open-redirect-firefox-encoded-dot.md) | verified | high | 2026-12-09 |
| [Java 在线代码执行器只禁 import 关键字：全限定类名直接实例化 JDK 类实现任意文件读取与网络外连](ctf-web-java-runner-import-ban-fqcn-file-read.md) | verified | medium | 2026-12-13 |
| [JS 边缘运行时沙箱逃逸：枚举 __runtime 内部符号 + Uint8Array 路径绕过字符串检查读文件](ctf-web-js-runtime-internal-symbol-uint8array-sandbox-escape.md) | verified | low | 2026-11-06 |
| [Ktor WebSocket 未授权订阅 + DSL SQL() 括号截断注入 H2，CREATE ALIAS 命令执行](ctf-web-ktor-websocket-dsl-sqli-h2-create-alias.md) | verified | high | 2026-11-06 |
| [Node 请求拆分 SSRF 打通 localhost 原型链污染，EJS outputFunctionName 注入 RCE](ctf-web-node-request-splitting-ssrf-prototype-pollution-ejs-rce.md) | verified | high | 2026-11-14 |
| [PHP base64_decode 非严格模式忽略尾部多余字符：提交 bXlmbGFn1 等追加字符的串，绕过对原 base64 串的黑名单，解码仍得 myflag](ctf-web-php-base64-decode-trailing-char-blacklist-bypass.md) | verified | high | 2026-12-15 |
| [PHP extract($_GET) 覆盖局部变量读 flag：filename=php://input 让 file_get_contents 取请求体与 sign 全等，再用 folg=flag 经 $$falg 变量变量读真 flag 文件](ctf-web-extract-get-php-input-variable-variable-flag-read.md) | verified | high | 2026-12-19 |
| [PHP hash_file 支持多 CRC 变体且错误信息泄露摘要：收集 crc32/crc32b/crc32c 三组校验码对 15 未知字节做 2²⁴ 爆破恢复文件内容](ctf-web-php-hash-file-crc-variants-flag-recovery.md) | verified | medium | 2026-12-11 |
| [PHP mt_rand 券码可预测：15 位优惠码按正负 substr 映射成 php_mt_seed 输入反推 seed，改 len=24 重算过校验](ctf-web-php-mt-rand-coupon-seed-recovery-php-mt-seed.md) | verified | high | 2026-12-19 |
| [PHP parse_str 单参数变量覆盖 + MD5 0e 弱比较：?id=key[99]=QNKCDZO 同时通过 != 与 == 双条件拿到 hint](ctf-web-parse-str-varcov-md5-0e-loose-compare.md) | verified | high | 2026-12-20 |
| [PHP 三步链：data:// 满足严格内容校验、php://filter 读源码发现 Flag::__toString、反序列化对象读 flag.php](ctf-web-php-data-wrapper-strict-equal-php-filter-tostring-file-read.md) | verified | medium | 2026-12-14 |
| [PHP 上传题双重绕过：extract($_POST) 用 _SERVER[REMOTE_ADDR] 覆盖超全局伪造 127.0.0.1，token 里目录名 ../ 穿越跳出 php_flag engine off 禁解析目录](ctf-web-extract-server-remote-addr-upload-dir-traversal-htaccess-escape.md) | verified | medium | 2026-12-13 |
| [PHP 先 strpos 检查再 urldecode 后全等比较：参数二次 URL 编码让检查看到 %xx 字面量、解码后等于目标串](ctf-web-php-strpos-before-urldecode-double-urlencode.md) | verified | high | 2026-12-17 |
| [PHP 双引号字符串 {$var(args)} 可变函数插值构造受限字符集 payload：targeting 只许 $(){} 字母数字时用 chr 拼出 . / 与函数名链，launch 的 eval 执行 chdir+ini_set 绕 open_basedir](ctf-web-php-double-quote-variable-function-interpolation-open-basedir.md) | verified | medium | 2026-12-15 |
| [PHP 双重 eval + 字符白名单：用异或块在 70 字符内拼出 `cat *` 执行命令](ctf-web-php-double-eval-xor-backtick-command.md) | verified | high | 2026-11-07 |
| [PHP 反序列化 __destruct call_user_func_array 回调 echo→system 命令注入：黑名单只滤空格与 flag，用反引号 + ${IFS} + flaflagg 双写绕过；入口靠 $$key 变量变量 + parse_str 覆盖过闸](ctf-web-php-varvar-parse-str-unserialize-destruct-call-user-func-echo-backtick-ifs-waf.md) | verified | high | 2026-12-20 |
| [PHP 后台 Cookie login_data 的 JSON admin_user 直拼 SQL 盲注：mid(hex(group_concat())) 逐字符，响应头数量为 9 作布尔 oracle；\uXXXX 转义写 d、=、#](ctf-web-sqli-cookie-json-admin-user-header-count-blind.md) | verified | low | 2026-12-20 |
| [PHP 多阶段认证绕过：str_replace 双写 + POST 数组转对象属性 + MD5 魔术哈希](ctf-web-php-str-replace-double-write-object-cast-md5-magic-hash.md) | verified | high | 2026-11-06 |
| [PHP 弱比较 + php://filter 读源码：==0 绕过、data:// 满足内容校验与 stripos 参数顺序](ctf-web-php-weak-compare-php-filter-data-wrapper.md) | verified | high | 2026-11-07 |
| [PHP 数组模拟栈溢出：srand(time()) 同步预测 canary/ASLR 偏移，改返回地址到 call_user_func_array 调 create_function 以 } 闭合注入代码](ctf-web-php-stack-vm-srand-time-canary-call-user-func-array-create-function.md) | verified | high | 2026-12-16 |
| [PHP 文件包含白名单截断绕过：checkFile 用 mb_substr 截取 ? 前内容与白名单比对，include 相对路径规范化把 source.php?../.. 抵消为 flag.php](ctf-web-php-include-whitelist-question-truncation-path-normalization.md) | verified | high | 2026-12-15 |
| [PHP 条件题的 data: 包装器与 QUERY_STRING 过滤绕过：file_exists 为假但 file_get_contents 返回指定内容，参数名 %5f 编码下划线](ctf-web-php-file-exists-data-wrapper-querystring-underscore.md) | verified | high | 2026-11-14 |
| [PHP7 switch 弱比较分派 + 数字前缀穿越串："2/../flag" 同时命中 case 2 与 require 路径穿越](ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal.md) | verified | medium | 2026-12-13 |
| [PHPInfo 页面 + LFI 临时文件包含 race：向 phpinfo 发超大填充 multipart 带马请求，趁 4096 缓冲输出未结束时用 LFI 包含 /tmp/phpXXXXXX 临时文件 getshell](ctf-web-phpinfo-lfi-tmp-upload-buffer-window-race.md) | verified | medium | 2026-12-15 |
| [preg_match /im 多行锚点放行换行注入：合法 IP 行后 %0a 接命令，c\at /fl\ag 拆词过黑名单](ctf-web-preg-match-multiline-ip-newline-command-bypass.md) | verified | high | 2026-12-19 |
| [Puppeteer bot 的 URLBlocklist 黑名单绕过：反斜杠改写路由 + URL 编码参数名，让带管理员 cookie 的 bot 访问本应被拦的 /giveflag?token=](ctf-web-bot-urlblocklist-backslash-path-encoded-param-bypass.md) | verified | high | 2026-11-08 |
| [Pwn2Win 2021 MessageKeeper：AppCache FALLBACK 前缀匹配 + Chrome 401 重试时序，逐字符泄露 admin token](ctf-web-appcache-fallback-prefix-match-retry-timing-token-leak.md) | verified | medium | 2026-11-17 |
| [Python 3.6 f-string 注入：eval 拼接里把 op 设为 +f、第三段写成 ru{表达式}，repr 的单引号串被 f 前缀变成 f-string 求值（op 也被引号黑名单过滤时绕过）](ctf-web-python-eval-fstring-prefix-concat-injection.md) | verified | high | 2026-12-21 |
| [Python eval 处理函数名拼接 + # 注释截断：action:trigger_event#; 让 eval(action+"_handler") 落到任意函数，事件队列先买后回滚把 flag 写进 Flask 客户端 Session Cookie 再解码](ctf-web-python-eval-handler-suffix-hash-comment-arbitrary-call-flask-session-decode.md) | verified | medium | 2026-12-16 |
| [Python eval(str(repr(v1))+op+str(repr(v2))) 拼接注入：op 只校验首字符与长度 2，第二个字符填单引号破串，借 True/False 回显做布尔盲注二分读 FLAG](ctf-web-python-eval-repr-concat-op-quote-breakout-blind.md) | verified | high | 2026-12-21 |
| [Python str.format 把 field 拼成 {1.<field>} 属性链：从 SQLAlchemy User 对象 __globals__ 跳到 flask g.flag](ctf-web-python-str-format-field-attribute-chain-flask-g-flag.md) | verified | high | 2026-12-19 |
| [Python 表达式求值沙箱逃逸：过滤只校验四则运算前缀且 int/float/abs 可收字符串，用 1+2+float(str([].__class__.__mro__[-1].__subclasses__()[40]("/flag").read())) 触发 float 转换异常，从 could not convert string to float 回显 flag](ctf-web-python-regex-prefix-float-str-exception-flag-echo.md) | verified | high | 2026-12-20 |
| [Razorcor（ASP.NET Core）登录 SQL 注入：反斜杠吞引号 + 多语句 replace/chr-concat/prepare 绕黑名单，secure_file_priv=/app 写 .cshtml 模板渲染 RCE](ctf-web-razorcor-login-sqli-multistatement-razor-template-rce.md) | verified | high | 2026-12-10 |
| [React 前端状态凭据提取：DevTools Components hooks、bundle 搜索 useState 初始值与断点堆栈](ctf-web-react-state-credential-extraction.md) | verified | high | 2026-11-14 |
| [Redis 键名注入：用户输入直接作为 GET 的 key，提交 admin_password 等相邻键名读出敏感值](ctf-web-redis-getkey-name-injection-read-adjacent-secrets.md) | verified | high | 2026-11-08 |
| [report bot 未校验 URL scheme：page.goto 直接执行 javascript: 伪协议 XSS，sendBeacon 外带同源数据](ctf-web-bot-report-javascript-scheme-xss-exfil.md) | draft | high | 2026-11-08 |
| [RFC 7168 HTCPCP-TEA 协议彩蛋：HTTP 方法改为 BREW、Content-Type 依次 message/coffeepot→message/teapot，读 300 响应的 Alternates 头找到茶类路径取 flag](ctf-web-rfc7168-brew-method-message-teapot-alternates-flag.md) | verified | high | 2026-12-20 |
| [robots.txt 泄露后台脚本：伪造 x-client-ip: 127.0.0.1 过本地管理员检查后，用 admin=1&url=file:// 的 URL 抓取参数 SSRF 读本机源码与 flag](ctf-web-x-client-ip-loopback-admin-url-file-scheme-ssrf.md) | verified | medium | 2026-12-20 |
| [RPO 反射 REQUEST_URI 把整页 HTML 当 JS：*/ 闭合页首 /* 注释、console.log(/*/ 借页尾 */ ) 收尾配平，URL 末尾补 / 防 * 被相对路径解析吃掉；反引号绕 htmlentities(ENT_QUOTES)、%2b 绕 urldecode、window.onload 等 DOM，向同机 bot 提交 localhost URL 以 127.0.0.1 回显 secret 后 img 外带](ctf-web-rpo-request-uri-html-comment-balance-localhost-bot-secret-exfil.md) | verified | high | 2026-12-21 |
| [sed 替换内容被用户控制时用 &（GNU sed 亦可用 \0）做恒等替换：强制替换变成无操作，保留并回显被匹配的敏感内容](ctf-web-sed-identity-replacement-ampersand-keep-match.md) | verified | high | 2026-12-12 |
| [Service Worker 路径双重解码 + scope 混淆 + navigationPreload 读取 /u/admin/dashboard](ctf-web-service-worker-double-decode-scope-navigation-preload.md) | verified | high | 2026-11-06 |
| [Shell 变量构造无字母数字完整命令：$#/$?/$(()) 造 0、自增造 1/2、base#n 与 $'\ooo' 拼字符，$0/${!#} 接双重 here-string 执行](ctf-web-shell-variable-herestring-no-alnum-command.md) | verified | high | 2026-11-14 |
| [Spring4Shell 前先用 .git 泄露的 server.xml 定位 appBase：按 chaitin/ROOT 指定 --dir 写 JSP Webshell](ctf-web-git-leak-serverxml-appbase-spring4shell-webshell.md) | verified | high | 2026-11-14 |
| [SQL 注入向反序列化数据列注入 UserInfo 对象：view.php 对 data 列 unserialize 后 curl 取 blog 字段，UNION SELECT 第 4 列塞入 O:8:"UserInfo" 串把 blog 设为 file:///var/www/html/flag.php，页面 base64 回填 iframe data URI 读出源码；union/**/select 过 WAF](ctf-web-sqli-unserialize-data-column-union-inject-ssrf-file-flag.md) | verified | high | 2026-12-20 |
| [SQLi 挖 sqlite_dbpage 删除记录 + ECDH/AES-GCM 网关重放命中隐藏 legacy bootstrap 接口](ctf-web-sqli-sqlite-dbpage-deleted-pcap-ecdh-gateway-bootstrap.md) | verified | high | 2026-11-06 |
| [SVG XXE + PHP 反序列化 include + SUID xxd + Go ChaCha20 解密全链](ctf-web-svg-xxe-php-deser-suid-xxd-go-chacha20.md) | verified | high | 2026-11-06 |
| [SVG 盲 XXE 读 .bash_history 与源码定位隐藏服务，再打源码中的 SQL 注入 INTO OUTFILE 写 shell](ctf-web-svg-xxe-history-source-sqli-outfile-shell.md) | verified | medium | 2026-11-21 |
| [try 内 return location 短路下的注入：const 声明同名 location 制造 TDZ 错误进入 catch 执行注入表达式](ctf-web-location-const-shadow-tdz-enter-catch.md) | verified | high | 2026-12-14 |
| [URL 抓取入口 path 参数的 URL 中 %0d%0a 注入 CRLF：加 X-XSS-Protection:0 与 Content-Length 把 <script src> 塞成请求体，借同源回显与 location.href 触发 XSS](ctf-web-ssrf-url-crlf-xss-protection-off-content-length-script.md) | verified | low | 2026-12-20 |
| [WebSocket 答题刷分：服务端下发答案 + 首题按提交 id 清零 + 分数跨局累积](ctf-web-websocket-quiz-id-reset-score-accumulate.md) | verified | high | 2026-12-13 |
| [zip 软链接任意文件读 → /proc/self/environ 的 UWSGI_INI/PWD 定位 uwsgi-nginx-flask 应用主程序 → 读源码 SECRET_KEY 伪造 Flask session](ctf-web-zip-symlink-proc-environ-uwsgi-flask-source-session-forge.md) | verified | medium | 2026-12-20 |
| [上传路径参数双重滥用：拼接 open 任意文件读取源码，os.system base64 命令注入输出落盘后再读取回读](ctf-web-file-path-cmdinj-output-drop-arbitread.md) | draft | high | 2026-11-08 |
| [仅 HTTP/3（QUIC）服务访问：浏览器 TCP 404 时用 curl-http3 容器带 --http3 取回内容](ctf-web-http3-quic-curl-docker-access.md) | verified | high | 2026-11-14 |
| [分数由前端 AES 加密提交：密钥/IV 在前端 JS 里，解出明文改分再重新加密即刷分](ctf-web-client-aes-score-forgery-hardcoded-key-iv.md) | verified | low | 2026-11-09 |
| [加密 uid Cookie 的解密回显接口当 oracle：替换为任意密文即可解出明文（动态 Flag）](ctf-web-encrypted-uid-cookie-decrypt-echo-oracle.md) | verified | high | 2026-11-11 |
| [单次请求盲注的组合数学编码：ORDER BY 布尔表达式把字符取值映射成表行排列，4 表排列积 1.77e15 可承载 9 位，余下 3 位探测+猜](ctf-web-order-by-row-permutation-combinatorics-single-shot-blind-guess.md) | verified | medium | 2026-12-15 |
| [单进程异步服务 fd 顺序分配猜 fd：RCE 后 subprocess.Popen 的 stdio 传整数 fd 20 把 /bin/sh 接到 20 个并发连接之一的 socket 上拿交互式 shell](ctf-web-twisted-popen-fd-guess-socket-interactive-shell.md) | verified | medium | 2026-12-17 |
| [原型链继承 nonce 绕过管理员校验 + Express 同名参数数组/截断路径穿越读文件](ctf-web-ezlog-prototype-inherited-nonce-query-array-traversal.md) | verified | high | 2026-11-06 |
| [命令名中的字母被禁时用花括号序列展开拼词（py{o..u}hon、SimpleHTTPSe{q..v}ve{q..v}）启动 HTTP 服务，由同机另一低限制会话取回文件](ctf-web-shell-brace-expansion-http-cross-session-file-read.md) | verified | high | 2026-12-13 |
| [在线 Makefile 编辑/构建功能命令执行：向将被执行的 target recipe 追加命令行，cat 被拦时用 tac 等价读取](ctf-web-makefile-editor-build-recipe-command-execution.md) | verified | medium | 2026-12-13 |
| [多后端（Python/PHP/Node）同表达式一致性裁决下的 polyglot 盲注：JS 大整数精度差选分支 + 三语言注释语法差隔离各端代码，一致才回显变布尔 oracle](ctf-web-multi-backend-polyglot-bigint-comment-blind-oracle.md) | verified | medium | 2026-12-15 |
| [存储型盲 XSS 打管理员 bot：分享表单参数污染（%26 注出 raw 参数）让 bot 进 raw 视图执行 XSS；admin 页只按来源 IP 鉴权，用管理员浏览器同源 XHR 读 admin 页源码并 CSRF 提交选 winner 表单](ctf-web-stored-xss-admin-bot-param-pollution-raw-ip-auth-xhr-csrf.md) | verified | medium | 2026-12-20 |
| [客户端 Wasm 游戏逻辑篡改：改 Minimax 比较或伪造棋盘与 proof 绕过服务端校验](ctf-web-wasm-client-game-logic-tamper-proof-forgery.md) | verified | high | 2026-11-06 |
| [布尔盲注遇每会话 10 次限制与按 IP 重新生成的随机 token：借代理 IP 固定 token 行，跨会话重置计数盲出后以代理提交](ctf-web-blind-sqli-session-limit-proxy-ip-token.md) | verified | high | 2026-12-17 |
| [无回显命令执行用 ping + $() + base64 把输出编码进 DNS 域名外带](ctf-web-noecho-ping-base64-dns-exfil.md) | verified | high | 2026-11-12 |
| [无字母数字命令拼接：用 $() 空替换与 $((~$(()))) 算术展开拼出目标字符串，绕过只放行符号的正则](ctf-web-shell-arithmetic-expansion-no-alnum-string.md) | verified | low | 2026-11-08 |
| [智能客服要求「用户名 + 编号」才给 flag：编号从公开 PDF 取，字符视觉相似（I/l/1）不对时靠变体枚举试出来](ctf-web-llm-bot-identity-proof-pdf-visual-similar-char-enumeration.md) | verified | medium | 2026-11-09 |
| [有序关键字正则 + 符号/空格/bash 多重过滤的组合绕过：反序拼接变量 + $IFS$1 + cat `ls` 全目录读取](ctf-web-ordered-flag-regex-concat-reorder-bypass.md) | verified | high | 2026-11-11 |
| [服务端 JS（casperjs）分析上传 HTML：页面 JS 以 127.0.0.1 身份 XHR /get_sourcecode 绕 remote_addr 校验泄源码；<script onload> 探内网端口；JS 用 FormData POST 127.0.0.1:6379 跨协议打 Redis 未授权（先塞 level=low_273eac1c 过 dbfilename 关键字过滤），config set dir/dbfilename 写带 Access-Control-Allow-Origin:* 的 shell.php，再 XHR /shell.php?_=flag.php 读 flag](ctf-web-casperjs-server-side-js-exec-internal-xhr-redis-webshell.md) | verified | high | 2026-12-20 |
| [未净化 autosave 草稿存储型 XSS + 非 httpOnly 会话与 sid_prev 备份 cookie 窃取管理员会话](ctf-web-autosave-xss-sid-prev-backup-cookie-admin-session.md) | verified | high | 2026-11-06 |
| [未来日期校验用 64 位 time_t、下游截断为 int32：超大年份时间戳回绕到目标日期（2038 问题）](ctf-web-time-t-int32-truncation-future-date-bypass.md) | verified | high | 2026-12-10 |
| [未签名角色 Cookie + PHP md5 魔术哈希双人复核 + loopback 预览 SSRF 读内网 flag](ctf-web-unsigned-role-cookie-md5-magic-hash-ssrf-loopback.md) | verified | high | 2026-11-06 |
| [模板变量输出被过滤：嵌套花括号 {{{{flag}}}} 让 flag 落入再次解析的键名并经 KeyError 回显](ctf-web-template-nested-braces-keyerror-flag-leak.md) | verified | medium | 2026-12-13 |
| [注册可控密码 + user.php?order=password 列表按密码排序：用新用户行与 admin 行的 HTML 位置比较作布尔 oracle，%xx 编码前缀逐字符二分猜出 admin 密码](ctf-web-order-by-password-sort-position-blind-oracle-register.md) | verified | low | 2026-12-20 |
| [游戏计分参数防作弊绕过：直接改 getGod=1000 会触发检测，改用 Burp Intruder 单线程按 0 到 1001 顺序逐个重放即通过并返回 flag](ctf-web-game-score-param-single-thread-sequential-replay-anticheat-bypass.md) | verified | medium | 2026-12-20 |
| [自助注册 admin + 拒绝分支 trace_id 回读调试日志：hex pickle 对象泄露 flag](ctf-web-admin-self-register-trace-id-pickle-log-leak.md) | verified | high | 2026-11-06 |
| [表达式求值只允许 [0-9a-z[]()+-*/ 空格] 且 Python eval 可用：eval(chr(...)+chr(...)) 拼任意代码，sleep 条件做时间盲注逐字符读 flag](ctf-web-python-eval-chr-concat-time-blind-whitelist.md) | verified | medium | 2026-12-15 |
| [西里尔同形字 admin 判断 + merge 原型污染满足全局对象属性取 flag](ctf-web-proton-cyrillic-homoglyph-admin-prototype-pollution.md) | verified | medium | 2026-11-14 |
| [计算器正则白名单 ^[0-9.]+\s*[*+-/]\s*[0-9.]+ 两处漏洞：字符类 +-/ 含逗号且未加 $ 只匹配前缀，1+1,<python> 以元组注入 Tornado 模板求值](ctf-web-regex-charclass-range-missing-anchor-tuple-ssti.md) | verified | high | 2026-12-20 |
| [路径参数要求当前 epoch 时间戳：本地 time() 与服务器时钟有偏差，Burp Intruder 从本地时间戳 -100 逐秒递增爆破命中](ctf-web-epoch-timestamp-path-param-clock-skew-intruder-bruteforce.md) | verified | medium | 2026-12-17 |
| [输出被捕获或丢进 /dev/null 的受限 shell：用 1>&2、>&0/2>&0、/dev/tty 与 $(tty) 把命令结果写回终端回显](ctf-web-shell-captured-output-fd-tty-recovery.md) | verified | high | 2026-12-13 |
| [随机数上下界同时依赖 date('s')：秒数归零时取值区间退化为单值，卡整点秒提交即命中](ctf-web-random-int-time-seeded-range-collapse.md) | verified | high | 2026-11-09 |
| [验证码只取 md5(随机数) 前 5 位并与提交值 md5 前缀比较：离线爆破整数原像 md5(i) 匹配前缀即可自动通过](ctf-web-captcha-md5-prefix-integer-preimage-bypass.md) | verified | high | 2026-11-17 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
