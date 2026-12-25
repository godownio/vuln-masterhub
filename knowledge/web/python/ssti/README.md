# Python SSTI

## 这层是什么

Jinja2、Mako、Tornado 模板注入。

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
| [Bottle SimpleTemplate SSTI：全角/斜体 Unicode、八进制转义与海象运算符绕过 WAF](web-python-ssti-bottle-unicode-octal-walrus-bypass.md) | verified | high | 2026-11-04 |
| [Bottle SSTI 同时禁花括号与点号：% 行语句加 getattr 绕过，无回显用 sleep 计时与重定向文件外带](web-python-ssti-bottle-brace-dot-banned-getattr-noecho-exfil.md) | verified | high | 2026-12-10 |
| [Bottle SSTI 花括号被过滤：借 Python 原型链污染改写 StplParser.default_syntax 新增 [[ ]] 分隔符，并用 $ 触发源码解析绕过 { } % < > _ 字符黑名单](web-python-ssti-bottle-default-syntax-pollution-delimiter-bypass.md) | verified | medium | 2026-12-10 |
| [Bottle SSTI 长度<25 且禁 open：用 % 行语句分多次请求往 __builtins__ 写名字，跨请求拼出 open/eval 读文件](web-python-ssti-bottle-percent-builtins-cross-request-staging.md) | verified | medium | 2026-12-10 |
| [Bottle 留言板存储型 SSTI：WAF 删除花括号后改用换行 % 行语句执行 Python 并写内存马（）](web-python-ssti-bottle-brace-strip-percent-line-memshell.md) | verified | high | 2026-12-10 |
| [Changedetection.io v0.45.20（CVE-2024-32651）通知模板 Jinja2 SSTI：Notification Body 注入 self.__init__ 链逃逸沙箱，Recheck 触发反弹 Shell](web-python-ssti-changedetection-cve-2024-32651-notification-body-rce.md) | verified | medium | 2026-12-12 |
| [cycler.next 全局链 + __getitem__ 字符串下标 + 相邻字面量：绕过黑名单的 Jinja2 print 语句块 payload 及其自动化生成](web-python-ssti-jinja2-cycler-getitem-adjacent-literal-fenjing.md) | verified | medium | 2026-11-08 |
| [Django str.format 注入无登录读 SECRET_KEY 的另一属性链：{user._groups.__class__.__base__.__init__.__globals__[QuerySet].__init__.__globals__[settings].SECRET_KEY}——AnonymousUser._groups(EmptyManager)→Manager→manager.py 的 QuerySet→query.py 的 settings](web-python-ssti-django-str-format-anonymoususer-groups-manager-queryset-settings-secret-key.md) | verified | high | 2026-12-21 |
| [Django str.format 注入直读用户密码哈希：{user.password} 泄露当前用户，get_object_or_404(User, pk=uid) 视图可读任意用户](web-python-ssti-django-str-format-user-password-hash-leak.md) | verified | high | 2026-12-22 |
| [Django str.format 注入经模型元数据链读 SECRET_KEY：user.groups.model._meta.app_config.module.admin.settings（admin 应用 models.py 顶部导入 settings）](web-python-ssti-django-str-format-model-meta-app-config-admin-settings-secret-key.md) | verified | medium | 2026-12-22 |
| [Django 模板字符串拼接用户名导致 SSTI 泄露账号密码](web-python-ssti-django-username-template-source-credential-leak.md) | verified | high | 2026-11-05 |
| [Django 模板注入经模型关系公共属性链读 settings.SECRET_KEY：source_field→opts→app_config→module.settings 绕过下划线限制](web-python-ssti-django-model-meta-settings-secret-key-leak.md) | verified | medium | 2026-11-15 |
| [FastAPI/Jinja2 SSTI：字符黑名单在 unquote 前检查，全量 URL 编码绕过并执行 os.popen](web-python-ssti-filter-before-unquote-full-urlencode.md) | verified | high | 2026-11-06 |
| [Flask 404 错误页把 request.url 渲染进 render_template_string：SSTI 经 sys.modules['__main__'] 读取 os.unsetenv 后仍驻留的模块级 flag](web-python-ssti-flask-404-request-url-main-module-flag.md) | verified | high | 2026-12-13 |
| [Flask config 全局被移除/禁用：经 get_flashed_messages（旧版 Flask 也可用 url_for）的 __globals__ 取 current_app.config 恢复配置读取](web-python-ssti-jinja2-current-app-config-recovery.md) | verified | high | 2026-11-14 |
| [Flask config 当跨请求对象暂存器：40 字符长度限制下分段拼出 lipsum→__globals__→os→popen 链](web-python-ssti-jinja2-config-update-cross-request-object-staging.md) | verified | high | 2026-12-13 |
| [Flask SSTI 字节级 WAF 绕过：含 {{ }} 的 JSON body 整体编码为 UTF-16，request.data 扫不到而 json.loads 自动识别](web-python-ssti-flask-json-utf16-body-byte-waf-bypass.md) | verified | high | 2026-12-13 |
| [Flask SSTI 黑名单/47 字符绕过：app.jinja_env.globals 的 sget/sset 分段拼出 __globals__ 与 read](web-python-ssti-jinja-custom-globals-session-payload-assembly.md) | verified | high | 2026-11-07 |
| [Flask 二次 str.format 注入：用户可控字段经 SQLAlchemy 模型实例属性链读 current_app.config 泄露 SECRET_KEY](web-python-ssti-flask-double-format-sqlalchemy-model-globals-secret-key.md) | verified | high | 2026-12-19 |
| [Flask 任意文件读取泄露 SECRET_KEY：伪造 session n1code 绕过输入过滤触发 render_template_string SSTI](web-python-ssti-flask-file-read-secret-key-session-forge.md) | verified | high | 2026-11-14 |
| [Flask 会话密钥泄露伪造 admin + Jinja2 相邻字符串字面量拼接绕过 SSTI 黑名单](web-python-ssti-jinja2-adjacent-literal-flask-session-forge.md) | verified | medium | 2026-11-06 |
| [Flask 存储型 SSTI：用户输入进入模板后 {{ config.items() }} 回显全部配置并读出 SECRET_KEY](web-python-ssti-flask-config-items-secret-key.md) | verified | high | 2026-12-20 |
| [Flask 模板注入双读竞态：并发 send/read 让首次读取旧内容通过「不含 {」WAF、二次读取命中恶意模板](web-python-ssti-double-read-race-send-read-waf-bypass.md) | verified | high | 2026-12-12 |
| [Flask 路由把 POST 字段交 Template 渲染：登录校验只比 username 与 base64(password)，Python2 子类循环匹配 catch_warnings 经 func_globals 取 os.popen 执行命令](web-python-ssti-flask-template-post-field-catch-warnings-func-globals-popen.md) | verified | medium | 2026-12-22 |
| [Flask/Werkzeug 无回显 SSTI：setattr 篡改 WSGIRequestHandler 的 protocol_version/server_version/sys_version、异常类 description 与 Response.default_status，把命令输出带进状态行、Server 头、错误页和状态码](web-python-ssti-werkzeug-server-class-attribute-status-header-errorpage-echo.md) | verified | high | 2026-12-13 |
| [Jinja2 2.x SSTI 数字黑名单绕过：全角数字替换子类索引（3.0+ 已失效）](web-python-ssti-jinja2-fullwidth-digit-index-bypass.md) | verified | medium | 2026-11-15 |
| [Jinja2 <2.8.1 沙盒绕过：模板内对字符串字面量调用 str.format 遍历对象属性泄露 __globals__，2.8.1 起抛 SecurityError](web-python-ssti-jinja2-str-format-sandbox-bypass-2-8-1.md) | verified | high | 2026-12-22 |
| [Jinja2 SSTI WAF 绕过：\x5f 十六进制下划线、attr 过滤器与 request.args 参数拆分](web-python-ssti-jinja2-waf-bypass-hex-attr-args.md) | verified | high | 2026-11-05 |
| [Jinja2 SSTI 全局链不可用时枚举 object 子类索引定位 Popen/os._wrap_close](web-python-ssti-jinja2-subclasses-index-rce.md) | verified | high | 2026-11-05 |
| [Jinja2 SSTI 关键字黑名单：Origin 头动态指定 request 访问器、Authorization 头指定 __getitem__，JSON 数组整体携带被禁标识符拼出 eval RCE](web-python-ssti-jinja2-request-header-selected-accessor-json-identifier-smuggle.md) | verified | high | 2026-12-10 |
| [Jinja2 SSTI 受限上下文取 __globals__：Template 无 Flask 全局时用 lipsum/cycler/joiner/namespace、Undefined 与 self](web-python-ssti-jinja2-template-limited-globals-undefined-self.md) | verified | high | 2026-11-15 |
| [Jinja2 SSTI 只回 success/error 且过滤数字与点号：用 os.popen 跑 bash 条件判断 + sleep 做时间盲注，数字改用 echo|wc -m 生成](web-python-ssti-jinja2-popen-bash-sleep-time-blind-digit-bypass.md) | verified | medium | 2026-11-09 |
| [Jinja2 SSTI 只过滤 flag 关键词：子类索引取 chr 拼接键名读取 doc['flag']](web-python-ssti-jinja2-flag-keyword-chr-subclass-index-bypass.md) | verified | high | 2026-11-06 |
| [Jinja2 SSTI 子类枚举工具类 gadget：LazyFile/FileLoader 读文件、ScriptInfo 取 Flask app、ImpImporter/BuiltinImporter 导入模块、HTTPConnection SSRF](web-python-ssti-jinja2-subclass-utility-gadgets.md) | verified | high | 2026-11-15 |
| [Jinja2 SSTI 字母全被过滤：标识符与命令全写八进制转义，用 ['\137...'] 下标访问](web-python-ssti-jinja2-letter-blacklist-octal-escape-subscript.md) | verified | medium | 2026-12-13 |
| [Jinja2 SSTI 字符受限：用 request.endpoint.4 取 _、request.mimetype（Content-Type）逐字符拼出 class/init/globals/builtins，config|attr 取 eval 执行命令并 dd+base64 分块外带](web-python-ssti-jinja2-request-attribute-char-pool-eval-chunked-exfil.md) | verified | high | 2026-12-10 |
| [Jinja2 SSTI 字符黑名单绕过：用 %c 格式化元组构造任意字符串（焚靖自动化）](web-python-ssti-jinja2-percent-c-char-blacklist-bypass.md) | verified | medium | 2026-11-14 |
| [Jinja2 SSTI 引号/加号/点号/中括号/下划线/数字/request 渐次封禁：dict|join 拼关键字 + self|string 索引取空格 + 过滤器字符串化字符集（sstilabs 11-13）](web-python-ssti-jinja2-self-string-charset-keyword-construction.md) | verified | high | 2026-11-14 |
| [Jinja2 SSTI 引号过滤绕过：request.method 作键，form 值切片取 __globals__ 与载荷，args/header 分别提供 __builtins__/eval](web-python-ssti-jinja2-request-method-key-form-args-headers-slice.md) | verified | high | 2026-11-18 |
| [Jinja2 SSTI 数字 0-9 被黑名单：用字符串 |length 的乘加运算构造子类索引数字](web-python-ssti-jinja2-length-arithmetic-number-construction.md) | verified | high | 2026-11-14 |
| [Jinja2 SSTI 数字被禁且造数过滤器不可用时：for 循环遍历 object 子类按 __name__ 匹配 _wrap_close 免下标直接调用 popen](web-python-ssti-jinja2-subclass-loop-name-match-no-index.md) | verified | medium | 2026-11-17 |
| [Jinja2 SSTI 无回显出链：下划线乘法拼出双下划线、字符串反序拼出 os、相邻字面量拼 import，把 cat /flag 重定向写进自身源码再 GET 读回](web-python-ssti-jinja2-noecho-flag-write-into-source.md) | verified | medium | 2026-11-08 |
| [Jinja2 SSTI 点/下划线/管道符全被过滤：用 str.format 的 :c 格式符逐字符拼出 __class__ 等关键字](web-python-ssti-jinja2-format-c-spec-char-construction-bypass.md) | verified | high | 2026-12-14 |
| [Jinja2 SSTI 直接读取模板上下文：doc.get + __builtins__['chr'] 拼接 flag 绕过关键词过滤](web-python-ssti-jinja2-context-doc-get-chr-keyword-bypass.md) | verified | high | 2026-11-06 |
| [Jinja2 SSTI 禁 [] : | {% 与 request/self/getattr/os/app 等多关键词：__getitem__ + lower() + 拼接拆分注入 before_request_funcs 内存马](web-python-ssti-jinja2-strict-blacklist-getitem-before-request-memshell.md) | verified | medium | 2026-12-13 |
| [Jinja2 SSTI 输入黑名单 + 输出子串检测双重绕过：{%print%} 替代 {{、attr 过滤器配 `~` 拼接关键字、命令结果接 |list 规避回显包含检查](web-python-ssti-jinja-print-attr-tilde-list-output-evasion.md) | verified | high | 2026-12-13 |
| [Jinja2 SSTI 过滤双花括号与引号：改用 {% if %} 语句块做布尔 oracle，request.values 传类链名/文件路径/字符集，subclasses()[40]("/flag").read()[i] 逐字符比较盲注](web-python-ssti-jinja2-if-statement-request-values-quoteless-blind-read.md) | verified | high | 2026-12-20 |
| [Jinja2 SSTI 连 request 访问器名都被禁：用 request.endpoint 字符下标 + ~ 拼回关键字 args，再从查询参数取 dunder 链执行命令](web-python-ssti-jinja2-endpoint-char-index-concat-keyword-rebuild.md) | verified | high | 2026-12-10 |
| [Jinja2 SSTI 长度分流 WAF 绕过：填充表达式到 514 并拆分黑名单](web-python-ssti-length-gated-waf-filler-blacklist-split.md) | verified | high | 2026-11-06 |
| [Jinja2 SSTI 黑名单下用 Range 头 + |string|random 逐字符重建 args，config.update 暂存，server_version 响应头回显](web-python-ssti-jinja2-range-random-char-reconstruct-config-staging.md) | verified | medium | 2026-12-10 |
| [Jinja2 SSTI 黑名单下的替代逃逸锚点：request/class 被禁时用 session/config 字典键访问，__init__ 被禁时用 __enter__ 取 __globals__](web-python-ssti-jinja2-session-config-enter-anchor-bypass.md) | verified | high | 2026-11-17 |
| [Jinja2 SSTI 黑名单绕过：%0c 换页符当空白并隔开 | 与过滤器名，Jinja2 format 过滤器的 %s 占位填 _ 拼出 __class__，request.cookies 传被禁词后 config.from_pyfile 执行载荷](web-python-ssti-jinja2-formfeed-format-cookies-config-frompyfile-bypass.md) | verified | medium | 2026-12-22 |
| [Jinja2 SSTI 黑名单绕过：dict(...)|join 动态拼关键字 + lipsum split 取单字符 + attr 调用 os.popen](web-python-ssti-jinja2-dict-join-keyword-construction.md) | verified | high | 2026-11-06 |
| [Jinja2 Template.from_string 直接编译拼接后的用户输入：base64 Cookie 中的 username 触发 SSTI RCE](web-python-ssti-jinja2-from-string-base64-cookie-concat-rce.md) | verified | high | 2026-12-14 |
| [Jinja2 |attr 过滤器绕过沙箱属性访问控制（CVE-2025-27516）：原生 str.format 属性遍历读取 __globals__](web-python-ssti-jinja2-attr-filter-format-sandbox-escape.md) | verified | medium | 2026-11-06 |
| [Jinja2 布尔报错盲注：1/(条件) 以 500/200 状态码逐字符提取数据](web-python-ssti-jinja2-boolean-error-blind.md) | verified | high | 2026-11-05 |
| [Jinja2 无回显 SSTI：{%} 语句内 exec 十六进制编码的 Flask 源码动态注册 /shell 命令回显路由](web-python-ssti-jinja2-blind-exec-hex-route-backdoor.md) | verified | high | 2026-11-18 |
| [Jinja2 自定义沙箱只禁调用不禁属性：用 info.__class__.parse_avatar.__globals__ 读模块全局盗取 RS256 私钥并伪造 JWT](web-python-ssti-jinja2-sandbox-attr-only-globals-key-leak.md) | verified | high | 2026-11-08 |
| [Jinja2/Flask SSTI 全盲仅返回渲染成功或异常：os.popen 执行 curl，把 cat flag 的命令替换结果拼进 URL 路径外带到攻击者 HTTP 日志](web-python-ssti-jinja2-blind-curl-oob-exfil.md) | verified | high | 2026-11-16 |
| [Jinja2/Flask SSTI：从暴露的全局对象经 __globals__ 直达 os.popen](web-python-ssti-jinja2-flask-globals-rce.md) | verified | high | 2026-11-05 |
| [JSON 参数进入 Jinja2：用 {%print%} 语句块替代 {{ }}、相邻字符串 'c''at' 绕过关键字过滤执行命令](web-python-ssti-jinja2-print-tag-adjacent-literal-json-cmd.md) | verified | medium | 2026-11-08 |
| [Mako SSTI：${} 与 <% context.write %> 代码块执行及 getattr 绕过过滤](web-python-ssti-mako-context-write-getattr-bypass.md) | verified | high | 2026-11-04 |
| [Mako 模板识别后用 getattr/__getitem__ 绕过点号与括号过滤做布尔盲注读文件](web-python-ssti-mako-percent-control-getattr-getitem-blind.md) | verified | high | 2026-11-06 |
| [Pyramid 无回显 SSTI：用 request.add_response_callback 注册 lambda，在响应发出前把 command 输出写进 response.text](web-python-ssti-pyramid-request-response-callback-echo.md) | verified | medium | 2026-11-09 |
| [Python SSTI 无回显第二条出路：覆盖 wsgiref ServerHandler 的 http_version/server_software/error_body 与 pyramid HTTPNotFound 的 explanation/title，把命令输出顶到响应头或错误页](web-python-ssti-wsgiref-handler-attribute-response-hijack.md) | verified | medium | 2026-11-08 |
| [Python str.format 二次格式化注入：注册用户名 {users.passwords} 泄露账号哈希并作为 Flask secret_key 伪造 session](web-python-ssti-str-format-double-format-dict-leak-flask-secret.md) | verified | high | 2026-11-09 |
| [Python 表达式 SSTI 黑名单绕过：getattr+chr 拼接 __class__/__globals__/__builtins__，AST 自动生成 payload](web-python-ssti-getattr-chr-blacklist-bypass.md) | verified | high | 2026-11-06 |
| [RAGFlow canvas 组件 Jinja2 SSTI：StringTransform/Message 渲染用户脚本到 root RCE（CVE-2026-28797）](web-python-ssti-ragflow-canvas-component-jinja2-rce.md) | verified | high | 2026-11-05 |
| [Tornado SSTI 字符受限与无回显：用 request/handler 上下文对象从请求参数取 payload，set_header/redirect/connection.write 回显](web-python-ssti-tornado-handler-request-bypass-echo.md) | verified | high | 2026-11-14 |
| [Tornado SSTI 泄露 cookie_secret 后伪造 filehash：按 md5(cookie_secret+md5(filename)) 计算签名读取任意文件](web-python-ssti-tornado-cookie-secret-filehash-file-read.md) | verified | high | 2026-11-14 |
| [Tornado SSTI 滥用 handler.application：default_router.add_rules + named_rules.target 解析任意点号函数（os.popen/open），add_handlers 注册常驻路由](web-python-ssti-tornado-application-router-arbitrary-call-memshell.md) | verified | medium | 2026-11-14 |
| [Tornado SSTI 类方法投毒内存马：覆写 RequestHandler.prepare/_handle_request_exception，connection.write 直写回显](web-python-ssti-tornado-class-method-poisoning-memshell.md) | verified | high | 2026-12-12 |
| [Tornado 模板注入：{% import os %}{{ os.system(...) }} 直接执行命令并反弹 shell](web-python-ssti-tornado-import-os-system-rce.md) | verified | medium | 2026-11-12 |
| [Tornado 模板语句注入 _tt_utf8=eval：在 {% raw %}/{{ }} 内用换行注入 Python 语句，把原样字符串交给 eval，绕引号/括号/关键字过滤](web-python-ssti-tornado-template-statement-injection-tt-utf8.md) | verified | medium | 2026-11-14 |
| [ZIP 上传文件名注入 Jinja SSTI：解压文件名拼入 render_template_string 渲染，八进制字面量拼出 cat /f* 绕过文件名不能含斜杠](web-python-ssti-zip-filename-render-template-string-octal-escape.md) | verified | high | 2026-12-13 |
| [上传文件内容被查看接口当 Jinja2 模板渲染：文件内容黑名单（含下划线）下的字符串合成绕过](web-python-ssti-upload-file-content-render-template-blacklist.md) | verified | high | 2026-12-11 |
| [先读源码再打 SSTI：用 file 参数读 app.py 与 waf.py，针对黑名单逐条构造 Jinja 注入](web-python-ssti-flask-source-read-waf-blacklist-driven-payload.md) | draft | low | 2026-11-08 |
| [数据集配置字段 Jinja2 模板求值：fsspec reference:// offset 注入导致 AI 平台生产 Worker RCE](web-python-ssti-huggingface-dataset-config-jinja2-offset-rce.md) | verified | high | 2026-11-05 |
| [无回显 SSTI 且点号被黑名单禁用：用中括号链取 `__globals__`/`__builtins__`，再从另一个请求参数取 exec 载荷反弹 shell](web-python-ssti-noecho-dot-banned-request-params-exec-reverse-shell.md) | verified | medium | 2026-11-09 |
| [模型端口劫持 SSRF 打 Redis + prompt 缓存投毒：str.format 求值 __globals__ 读取 FLAG](web-python-ssti-redis-prompt-cache-poison-format-globals.md) | verified | high | 2026-11-06 |
| [模板 include_prompt 未隔离内部片段：直接 include review_gate 读取隐藏 flag](web-python-ssti-internal-snippet-include-prompt-access.md) | verified | medium | 2026-11-06 |
| [污染 jinja2.runtime.exported 向生成的模板源码注入任意 Python 语句](web-python-ssti-jinja2-runtime-exported-pollution.md) | verified | medium | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
