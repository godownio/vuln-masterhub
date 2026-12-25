# Python 框架

## 这层是什么

Flask、Django、FastAPI 等框架漏洞。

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
| [aiohttp 静态路由 follow_symlinks=True 分支 joinpath(filename).resolve() 未校验子路径：`..` 穿越读取任意文件（XVE-2024-1472，3.9.2 修复）](web-python-framework-aiohttp-add-static-follow-symlinks-path-traversal.md) | verified | high | 2026-11-11 |
| [AstrBot CVE-2025-48957：auth_middleware 放行 /api/chat/get_file + os.path.join 路径遍历任意文件读取](web-python-framework-astrbot-cve-2025-48957-get-file-auth-bypass-path-traversal.md) | verified | high | 2026-11-06 |
| [AstrBot 硬编码 JWT 密钥 + 插件上传 RCE（CVE-2025-55449）：伪造 HS256 token 调用 /api/plugin/install-upload 触发 __import__ 执行](web-python-framework-astrbot-cve-2025-55449-hardcoded-jwt-plugin-upload-rce.md) | verified | high | 2026-11-06 |
| [authentik LDAP Source debug 接口 filter_backends 置空导致匿名越权读取目录元数据（CVE-2026-55106）](web-python-framework-authentik-ldap-debug-filter-backends-bypass.md) | verified | high | 2026-11-05 |
| [Bottle 框架内存马：运行时注册 route 或 add_hook('before_request') 钩子，经响应头/abort 回显命令](web-python-framework-bottle-route-addhook-runtime-memshell.md) | verified | high | 2026-12-10 |
| [D-Tale 硬编码 SECRET_KEY 伪造 Flask 会话 + settings.query 落盘，经 run_query 的 df.query 执行代码（CVE-2024-3408）](web-python-framework-dtale-hardcoded-secret-session-settings-query-rce.md) | verified | high | 2026-11-09 |
| [Django __in 分片路径的占位符错位：bilateral transform 把 None 编成 LOWER(NULL)，zip 非 strict 丢掉 SQL 片段留下多余参数，含 %s 的别名吸收即注入（CVE-2026-132092）](web-python-framework-django-in-split-bilateral-transform-alias-percent-sqli.md) | verified | medium | 2026-12-25 |
| [Django annotate/aggregate/extra 列别名 kwargs 键 SQL 注入（CVE-2022-28346）：字典展开的键未过 check_alias 直入 SQL 别名](web-python-framework-django-annotate-kwargs-alias-sqli.md) | verified | medium | 2026-11-15 |
| [Django CVE-2019-14234：JSONField/HStoreField 的 KeyTransform.as_sql 用 % 字符串格式化把 lookup_name 直拼进 SQL，filter(**{...}) 字典键或 admin 列表筛选可控即注入，可堆叠 COPY FROM PROGRAM 到 PostgreSQL RCE](web-python-framework-django-jsonfield-keytransform-sqli-cve-2019-14234.md) | verified | medium | 2026-12-15 |
| [Django DEBUG 错误页 Local vars 泄露 MongoDB 用户记录：username[] 数组参数触发未捕获异常，回显 pbkdf2 密码哈希](web-python-framework-django-debug-localvars-password-hash-leak.md) | verified | high | 2026-11-18 |
| [Django DEBUG 错误页 Traceback 源码回显泄露：数组型参数（url[]）触发异常后，技术 500 页逐帧展示源码，硬编码在机器人/视图函数里的 flag 与校验逻辑被直接读出](web-python-framework-django-debug-array-param-source-view-leak.md) | verified | medium | 2026-12-21 |
| [Django DEBUG 错误页泄露 settings：JENKINS_AUTHORIZATION Basic 凭据与 JENKINS_URL 被读出](web-python-framework-django-debug-settings-jenkins-basic-credential-leak.md) | verified | medium | 2026-11-07 |
| [Django Extract/Trunc 日期函数 SQL 注入（CVE-2022-34265）：lookup_name/kind 直拼各数据库后端 SQL，四库 Extract 可注入](web-python-framework-django-cve-2022-34265-extract-trunc-sqli.md) | verified | high | 2026-11-15 |
| [Django GeoDjango RasterField 任意文件写入（CVE-2026-124827）：data definition 的 driver/name 未校验，Admin/ModelForm 的 full_clean 读取字段即让 GDAL 非 MEM 驱动落盘，无需 save()](web-python-framework-django-rasterfield-gdal-driver-arbitrary-file-write.md) | verified | high | 2026-12-25 |
| [Django GIS 函数/聚合 tolerance 参数 Oracle SQL 注入（CVE-2020-9402）：tolerance 未参数化直拼 SDO 查询模板](web-python-framework-django-gis-tolerance-oracle-sqli.md) | verified | high | 2026-12-14 |
| [Django order_by 带点列名 SQL 注入（CVE-2021-35042）：add_ordering 遇点号跳过校验，RawSQL 只包裹表名不处理列名](web-python-framework-django-orderby-dot-column-sqli.md) | verified | high | 2026-11-15 |
| [Django ORM __range 三值 + 含 %s 的别名或 JSON key transform 吸收多余参数，psycopg3 ClientCursor 在双引号标识符内替换 %s 实现 SQL 注入（CVE-2026-132092）](web-python-framework-django-range-alias-percent-placeholder-sqli.md) | verified | high | 2026-12-25 |
| [Django ORM 注入放大：extra(where) 用 format 拼值导致 SELECT 注入，save() 回写被注入行全部字段把读升级为改，session 键名拼接可控 username 又让 root 密钥被弱 user 密钥覆盖](web-python-framework-django-extra-format-injection-save-update-session-key.md) | verified | medium | 2026-12-14 |
| [Django runserver 任意文件写转 RCE：把 sitecustomize.py 写入 PYTHONPATH 目录后覆盖 manage.py 触发自动重载，下一次 Python 解释器启动即执行（或写 .pth）](web-python-framework-django-file-write-sitecustomize-manage-autoreload-rce.md) | verified | high | 2026-12-25 |
| [Django signed_cookies 客户端会话伪造：SECRET_KEY 泄露 + 数据库密码哈希计算 _auth_user_hash 冒充 admin](web-python-framework-django-signed-cookies-session-forge-auth-user-hash.md) | verified | high | 2026-12-14 |
| [Django SQL Explorer 后台 SQL 执行：SELECT load_extension 加载上传 DLL 到 RCE](web-python-django-sql-explorer-load-extension-dll-rce.md) | verified | high | 2026-11-06 |
| [Django StringAgg 分隔符 SQL 注入（CVE-2020-7471）：聚合模板把 delimiter 直拼进 STRING_AGG，单引号闭合改写整条查询](web-python-framework-django-stringagg-delimiter-sqli.md) | verified | high | 2026-11-15 |
| [Django 中间件源码植入 HTTP 头命令后门：改 MessageMiddleware 实现隐蔽驻留](web-python-framework-django-middleware-http-cmd-backdoor.md) | verified | high | 2026-11-15 |
| [Django 关系查询盲注 + Nginx ..%2f 路径穿越：从密码哈希到管理后台](web-python-framework-django-orm-relationship-blind-injection-nginx-path-bypass.md) | verified | high | 2026-11-06 |
| [FastAPI + Jinja2 SSTI 无回显：request.__class__.__init__.__globals__ 取 sys/eval，app.add_api_route 注入内存马](web-python-framework-fastapi-jinja2-ssti-add-api-route-memshell.md) | verified | high | 2026-11-07 |
| [FastAPI 启动后动态挂中间件与异常处理器：add_middleware/add_exception_handler 失效，改 user_middleware 并重建 middleware_stack 或直接写 ExceptionMiddleware._status_handlers](web-python-framework-fastapi-post-startup-middleware-exception-memshell.md) | verified | high | 2026-12-12 |
| [FastAPI 路由注册内存马：遍历 sys.modules 定位 FastAPI 实例并动态注册后门路由](web-python-framework-fastapi-sys-modules-route-memshell.md) | verified | high | 2026-11-06 |
| [FastAPI/ASGI 中间件 __call__ 热补丁内存马：gc.get_objects() 定位实例，工厂模式应用也能注入](web-python-framework-fastapi-gc-asgi-middleware-memshell.md) | verified | high | 2026-11-06 |
| [Flask debug 模式无回显取数：raise Exception(popen(cmd).read()) 让命令输出进 Werkzeug 调试 traceback](web-python-framework-flask-debug-exception-traceback-command-echo.md) | verified | high | 2026-11-16 |
| [Flask error_handler_spec 404 错误处理器内存马：RC4 加密命令通道 + X-Token-Auth 鉴权](web-python-framework-flask-error-handler-404-rc4-backdoor.md) | verified | high | 2026-11-06 |
| [Flask file:// 沙箱：os.path.join 遇绝对路径丢弃沙箱前缀，startswith(base_dir) 校验反而通过，读 __pycache__/*.pyc 绕过 .py 过滤泄露源码](web-python-framework-flask-file-sandbox-ospathjoin-absolute-pyc-read.md) | verified | medium | 2026-12-19 |
| [Flask SECRET_KEY 可预测：uuid.getnode()（MAC）作为 random.seed 播种，读网卡地址后离线复算并伪造会话](web-python-framework-flask-secret-key-getnode-prng-predict.md) | verified | medium | 2026-12-13 |
| [Flask SECRET_KEY 被写入客户端会话：HEAD 触发 `method != "GET"` 分支后，从 cookie 直接读出密钥并伪造 admin](web-python-framework-flask-secret-key-nonget-branch-session-cookie-leak.md) | verified | medium | 2026-12-13 |
| [Flask teardown 钩子内存马：teardown_request/teardown_appcontext 响应后执行与静态目录落盘回显](web-python-framework-flask-teardown-hook-memshell.md) | verified | high | 2026-11-09 |
| [Flask 会话签名密钥弱口令爆破与 Cookie 伪造：flask-unsign --unsign/--sign 冒充任意用户并枚举有效用户名](web-python-framework-flask-session-weak-secret-bruteforce-forge-enum.md) | verified | high | 2026-11-12 |
| [Flask 启动时模板清单快照 + 可控崩溃重启：写入恶意 Jinja 模板后绕过白名单触发 SSTI](web-python-framework-flask-template-list-startup-snapshot-restart-ssti.md) | verified | high | 2026-11-08 |
| [Flask 头像 URL 下载全链：file:// 任意读 → Redis CRLF 提权 → RestrictedUnpickler → root XML-RPC 读 flag](web-python-framework-flask-avatar-url-file-read-redis-crlf-pickle-root-rpc.md) | verified | high | 2026-11-06 |
| [Flask 方法覆盖与组件注册型内存马：handle_user_exception/process_response/jinja_env](web-python-framework-flask-method-override-component-memshell.md) | verified | high | 2026-11-05 |
| [Flask 注册接口 model_form(User) + populate_obj：表单自动生成全部模型列，注册时提交 is_admin=true 直接成为管理员并访问管理 API 取隐藏 flag](web-python-framework-flask-wtforms-model-form-populate-obj-register-mass-assignment.md) | verified | high | 2026-12-13 |
| [Flask 装饰器顺序写错致鉴权失效：@login_required 写在 @app.route 之上时，路由表注册的仍是未包装的原视图函数，未登录可直接访问](web-python-framework-flask-login-required-decorator-order-inert.md) | verified | medium | 2026-12-21 |
| [Flask 调试模式 Werkzeug 控制台 PIN 可预测伪造导致任意代码执行](web-python-framework-flask-werkzeug-debug-pin-forgery.md) | verified | high | 2026-11-05 |
| [Flask 运行期改写 static_folder 指向根目录：经 /static/ 读取任意文件](web-python-framework-flask-static-folder-arbitrary-file-read.md) | verified | medium | 2026-11-05 |
| [Flask 钩子注册表内存马：SSTI/eval 直接改写 before/after/url_value/template_context 钩子](web-python-framework-flask-hook-registry-memshell.md) | verified | high | 2026-11-05 |
| [Flask 非 debug 回显：sys.modules[__main__] 取运行中 app、debug=False 后 add_url_rule 注册 /shell 后门路由](web-python-framework-flask-main-module-app-add-url-route-echo.md) | verified | medium | 2026-11-16 |
| [Flask 高版本路由注册内存马：重置 _got_first_request 绕过 @setupmethod 动态加路由](web-python-framework-flask-route-registration-memshell.md) | verified | high | 2026-11-05 |
| [h3blog /admin/download 无鉴权路径穿越：fileName 逃逸 uploads 任意文件读取并在下载后删除](web-python-framework-h3blog-download-path-traversal-file-read-delete.md) | verified | high | 2026-11-07 |
| [h3blog 后台代码生成字段注入：把元数据写进生成的 Python 视图源码，访问生成接口触发 os.system RCE](web-python-framework-h3blog-gencode-field-code-injection-rce.md) | verified | high | 2026-11-07 |
| [httpx multipart boundary 注入 + Werkzeug 临时文件 /proc/self/fd 竞争：从 API_KEY 泄露到 Jinja SSTI RCE](web-python-framework-httpx-boundary-injection-werkzeug-tempfile-jinja-ssti.md) | verified | medium | 2026-11-06 |
| [JSON 里的 \u005f 绕过 dunder 黑名单：污染 Flask app.config 的 XML 串，再用本地路径实体读文件](web-python-framework-json-unicode-dunder-blacklist-bypass-config-xml-xxe.md) | verified | medium | 2026-11-09 |
| [JumpServer 作业 Playbook 关键字黑名单绕过：\u 转义 delegate_to/ansible_connection 骗过文本检查，Ansible local 连接在 Celery 容器执行命令（CVE-2024-29201）](web-python-framework-jumpserver-playbook-unicode-keyword-bypass-local-rce.md) | verified | high | 2026-11-10 |
| [JumpServer 未授权 RCE 链：CeleryLogWebsocket 读日志泄露 user/asset/system_user，connection-token 的 user-only 参数整体放行换 20s token，koko /ws/token/ 无认证建立终端执行命令](web-python-framework-jumpserver-celery-log-ws-connection-token-koko-unauth-rce.md) | verified | high | 2026-11-18 |
| [MaxKB <1.9.0 函数库 debug 接口代码执行（CVE-2024-56137）：code 落盘 py 后经 subprocess 执行](web-python-framework-maxkb-cve-2024-56137-function-lib-debug-rce.md) | verified | high | 2026-11-08 |
| [Mercury 未授权 Jupyter Kernel API 导致 RCE](web-python-framework-mercury-unauth-jupyter-kernel-rce.md) | verified | high | 2026-11-04 |
| [Mercury 路径黑名单漏逗号导致 /lab 与终端接口未授权](web-python-framework-mercury-blocklist-comma-terminal.md) | verified | high | 2026-11-04 |
| [MindsDB CVE-2025-68472：PUT /api/files JSON 上传分支跳过校验，os.path.join 路径遍历未授权任意文件读取](web-python-framework-mindsdb-cve-2025-68472-file-api-json-path-traversal.md) | verified | high | 2026-11-06 |
| [pgAdmin 4 ≤8.4 Windows 认证后 RCE（CVE-2024-3116）：filemanager 上传恶意 psql.exe + validate_binary_path 执行可控路径二进制](web-python-framework-pgadmin-cve-2024-3116-validate-binary-path-upload-rce.md) | verified | medium | 2026-11-09 |
| [pgAdmin 4 ≤9.1 认证后 RCE（CVE-2025-2945）：借已配置 PostgreSQL 连接执行 Python](web-python-framework-pgadmin-cve-2025-2945-authenticated-rce.md) | verified | medium | 2026-11-05 |
| [pydash.set_ 可控路径篡改 Flask jinja_loader.searchpath 读取任意模板文件](web-python-framework-pydash-set-jinja-loader-searchpath.md) | verified | high | 2026-11-05 |
| [Pyramid 运行时路由内存马：栈帧回溯取 Configurator，add_route/add_view 后必须 commit 才生效](web-python-framework-pyramid-runtime-route-memshell-commit.md) | verified | medium | 2026-11-08 |
| [Python AST 规则引擎签名规范化碰撞与 exec 剪枝缺陷导致沙箱逃逸](web-python-framework-ast-eval-signature-canonicalization-bypass.md) | verified | high | 2026-11-05 |
| [Python f-string 拼接 Redis Lua 脚本致 Lua 注入：cookie 里的 session id 未过滤直接拼进脚本，用引号闭合注入 redis.call("set",...) 给任意 session 键赋值](web-python-framework-redis-lua-fstring-session-cookie-injection.md) | verified | medium | 2026-12-21 |
| [PyTorch distributed RPC 任意函数调用：加入集群的 worker 通过 rpc_sync 让 master 执行 eval 等任意可调用对象](web-python-framework-pytorch-rpc-arbitrary-function-call-rce.md) | verified | high | 2026-11-07 |
| [Rasa model_server 响应头 filename 路径穿越任意文件写入](web-python-framework-rasa-model-server-filename-path-traversal.md) | verified | high | 2026-11-05 |
| [Rasa 恶意模型 metadata.json 图 schema 动态导入导致 RCE](web-python-framework-rasa-model-metadata-importlib-rce.md) | verified | high | 2026-11-05 |
| [Rasa 未授权上传恶意模型替换对话内容](web-python-framework-rasa-malicious-model-dialogue-hijack.md) | verified | medium | 2026-11-05 |
| [REST API 的 group 查询参数被当作分组属性名：只拦下划线开头 + group in dir(model) 的校验挡不住列名，group=flag 把敏感列值当作分组键回显](web-python-framework-group-query-param-getattr-attribute-leak.md) | verified | high | 2026-12-13 |
| [Sanic static handler 关键词污染：pydash.set_ 沿 __class__.__init__.__globals__ 改 directory_view/_parts/file_or_directory 实现目录遍历与任意文件读取](web-python-framework-sanic-static-handler-keywords-pollution.md) | verified | high | 2026-11-08 |
| [Supervisord XML-RPC 方法名点号遍历：supervisor.supervisord.options.warnings.linecache.os.system 调到 os.system 执行命令（CVE-2017-11610）](web-python-framework-supervisord-xmlrpc-dotted-method-os-system-rce.md) | verified | medium | 2026-12-17 |
| [web.py 0.38 查询参数 reparam() eval 注入：可控 limit 拼入 SQL 后 ${Python 表达式} 被 $ 插值求值，经 catch_warnings._module.__builtins__ 调 os.system 实现 RCE](web-python-framework-webpy-reparam-eval-expression-injection-rce.md) | verified | high | 2026-12-20 |
| [Werkzeug 3.0.3+ 调试控制台 trusted_hosts 限制绕过：Host 头改 127.0.0.1/localhost 远程访问 /console](web-python-framework-werkzeug-debug-trusted-hosts-host-bypass.md) | verified | high | 2026-12-13 |
| [Werkzeug 调试 PIN 版本差异：md5/sha1 算法与 machine-id 读取顺序不同，按版本构造才能算出 Flask 调试控制台 PIN](web-python-framework-werkzeug-debug-pin-version-matrix-md5-sha1.md) | verified | high | 2026-11-15 |
| [Werkzeug 调试控制台认证 cookie 离线伪造：__wzd<SHA1 前 20 位> + 未来时间戳|hash_pin(pin)](web-python-framework-werkzeug-debug-auth-cookie-offline-forge.md) | verified | high | 2026-12-13 |
| [任意文件读取按 /proc/self/maps 遍历 /proc/self/mem 内存段，扫描运行时生成的 Flask SECRET_KEY 再伪造 session](web-python-framework-flask-proc-self-mem-secret-key-scan.md) | verified | medium | 2026-11-14 |
| [任意文件读取泄露硬编码 WERKZEUG_DEBUG_PIN：Flask 调试控制台直接 RCE](web-python-framework-flask-debug-pin-file-read-console-rce.md) | verified | high | 2026-11-05 |
| [共享 Jupyter Server Contents API 无租户作用域：同实例同根目录下的跨隔离文件状态信道](web-python-framework-jupyter-contents-shared-root-state-channel.md) | verified | medium | 2026-11-05 |
| [内置函数字典分发劫持：用户可控列表使 functions[func](args) 调用 eval，结合 after_request 注册表植入命令回显内存马](web-python-framework-builtins-dispatch-eval-flask-memshell.md) | verified | high | 2026-12-13 |
| [多层代理下的来源 IP 校验绕过：WSGI 把 X_Forwarded_For 归一化为 X-Forwarded-For，Flask proxy_fix 引号/IPv6 scope 解析差异与 SSRF 地址解析不一致](web-python-framework-wsgi-underscore-xff-flask-proxyfix-ipv6-scope-ssrf.md) | verified | medium | 2026-11-14 |
| [旧版 Werkzeug 调试控制台 /console 无 PIN 保护：直接执行 Python 表达式 RCE](web-python-framework-werkzeug-legacy-console-no-pin-rce.md) | verified | high | 2026-11-09 |
| [覆盖 wsgiref.simple_server.WSGIServer.application 完成整应用替换：不落盘、不影响后续请求解析的 WSGI 层内存马（原路由表被整体顶替）](web-python-framework-wsgiref-server-application-overwrite-memshell.md) | verified | medium | 2026-11-09 |
| [调试反馈接口按 trace_id 回显序列化堆栈：hex 编码 pickle 对象内嵌 flag](web-python-framework-debug-feedback-trace-pickle-leak.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
