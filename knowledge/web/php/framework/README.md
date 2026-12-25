# PHP 框架

## 这层是什么

ThinkPHP、Laravel、Yii 等框架漏洞。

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
| [74CMS 后台风格模板 tpl_dir 经 stripslashes(var_export) 写入 config.php：闭合数组字符串注入 eval，访问配置即 getshell](web-php-framework-74cms-tpl-dir-config-php-injection.md) | verified | high | 2026-12-18 |
| [BageCMS 3.1.3 的 r=vul&keyword= 报错 SQL 注入：拖 bage_admin 破解 MD5，后台模板插 eval 经 r=tag 执行](web-php-framework-bagecms-keyword-error-sqli-admin-template-rce.md) | verified | medium | 2026-11-14 |
| [CakePHP HTTP 客户端 FormData 的 @ 前缀文件上传语义：data[test]=@/etc/passwd 经 addFile→file_get_contents 任意本地文件读取并发往外控 URL](web-php-framework-cakephp-http-client-formdata-at-file-read.md) | verified | high | 2026-12-20 |
| [Catfish CMS 4.5.7 评论存储型 XSS 在后台评论管理执行 → 无 csrf_token 同源调后台 write() 写文章、clearcache() 清缓存 → 访问前台触发 Cache::set('hunhe_index1') 重建 TP5 缓存，runtime/cache/<md5>.php 可 Web 访问即 Getshell](web-php-framework-catfish-comment-xss-csrf-admin-write-clearcache-tp5-cache-webshell.md) | verified | medium | 2026-12-22 |
| [CMS Made Simple 链式利用：CVE-2019-9053 SQL 注入取回 pwreset token 重置管理员口令，再由设计师权限用 Smarty {function name=} 注入 RCE](web-php-framework-cmsms-sqli-pwreset-token-smarty-function-rce.md) | verified | medium | 2026-11-08 |
| [Discuz! X3.5 utility/convert 配置导入把可控数组键写回 PHP 配置文件导致代码执行](web-php-discuz-utility-convert-saveconfig-key-injection-webshell.md) | draft | low | 2026-11-09 |
| [DokuWiki 禁用 recent/revisions 后 ?do=diff 仍泄露旧版本内容：从修订下拉找回已删除的 flag](web-php-framework-dokuwiki-diff-revision-history-disclosure.md) | verified | high | 2026-11-15 |
| [DolphinPHP 后台行为管理日志规则注入：call_user_func 回调任意函数 RCE（v1.5.0；v1.5.1 黑名单可绕过）](web-php-framework-dolphinphp-action-log-rule-call-user-func-rce.md) | verified | high | 2026-11-08 |
| [FrankenPHP splitPos 大小写折叠长度差：KK.txt.php 被解析为执行 KK.txt 的 PHP 脚本](web-php-frankenphp-splitpos-unicode-casefold-path-differential.md) | verified | high | 2026-11-06 |
| [Joomla 3.7 com_fields 未授权 SQL 注入：list[fullordering] 直接拼进 ORDER BY，用 extractvalue/updatexml 报错注入取 users 表哈希再爆破进后台](web-php-framework-joomla-com-fields-fullordering-unauth-sqli.md) | verified | high | 2026-11-08 |
| [Joomla 模块参数二次注入（CVE-2019-19846）：XML 字段缺 validate=options，date_field/list.ordering 入库后拼入 com_content 查询](web-php-framework-joomla-module-params-second-order-sqli-cve-2019-19846.md) | verified | medium | 2026-12-14 |
| [Laravel 5.4 密码重置 token 明文存 password_resets：经 SQL 注入读出 token 走 /password/reset 重置任意账号密码](web-php-framework-laravel54-password-reset-token-plaintext.md) | verified | high | 2026-12-20 |
| [Laravel 5.8 Rule::unique()->ignore() SQL 注入：ignore 值闭合 unique 规则串引号、CSV 拆字段后把可控列名（idColumn）带入 PDO WHERE 报 Unknown column](web-php-framework-laravel-unique-ignore-sql-injection-idcolumn.md) | verified | medium | 2026-12-15 |
| [Laravel CVE-2018-15133：APP_KEY 泄露后伪造 Cookie / X-XSRF-TOKEN 密文触发反序列化 RCE](web-php-framework-laravel-cve-2018-15133-appkey-cookie-xsrf-unserialize-rce.md) | verified | high | 2026-12-14 |
| [Laravel Ignition debug 模式 RCE：日志写入 PHAR + php://filter 解码（CVE-2021-3129）](web-php-framework-laravel-ignition-debug-log-phar-rce.md) | verified | high | 2026-11-16 |
| [Laravel Livewire CVE-2025-54068：快照校验缺陷导致未授权 PHP 对象注入 RCE](web-php-framework-livewire-cve-2025-54068-snapshot-hydration-rce.md) | verified | high | 2026-11-05 |
| [Laravel 编译视图缓存：storage/framework/views/<sha1(模板绝对路径)>.php 按 mtime 判过期，删除编译文件强制 Blade 重编译](web-php-framework-laravel-compiled-view-sha1-expired-recompile.md) | verified | high | 2026-12-20 |
| [Laravel 资料更新接口 update($request->all()) 批量赋值：把表单字段名从 name 改成 amount 等敏感列即可改余额/自助充值](web-php-framework-laravel-update-request-all-mass-assignment-amount-balance.md) | verified | medium | 2026-12-22 |
| [laravel-admin 1.8.19 后台头像上传任意文件（CVE-2023-24249）：原始文件名落盘 public/uploads/images，上传 .php 即 WebShell](web-php-framework-laravel-admin-cve-2023-24249-avatar-upload-webshell.md) | verified | medium | 2026-12-12 |
| [Magento 低权限管理员 RCE：产品 Design 布局 XML 用 block/action 调 Template::fetchView，strpos 前缀校验被 ../ 路径遍历绕过，包含自定义选项上传的 .phtml](web-php-framework-magento-product-layout-xml-fetchview-traversal-phtml-rce.md) | verified | high | 2026-12-18 |
| [Magento 邮件模板 {{css file="..."}} 指令路径遍历：cssDirective → getCssFilesContent 不做 ../ 校验，低权限管理员读任意本地文件并回显进模板](web-php-framework-magento-email-template-css-directive-path-traversal-lfi.md) | verified | high | 2026-12-18 |
| [PHPOK 5.3 前台 sort 参数直达 ORDER BY：api.php project/index 无认证时间盲注，sleep 按结果行数放大](web-php-framework-phpok53-front-sort-orderby-time-blind-sqli.md) | verified | high | 2026-12-14 |
| [PHPOK 5.3 前台 sqlext 注入：token 换合法调用标识后 ext[sqlext] 特判反转义引号，经 phpok 动态调用拼进 WHERE 时间盲注](web-php-framework-phpok53-front-sqlext-token-where-injection.md) | verified | high | 2026-12-14 |
| [Shopware 5.3.3 后台 loadPreview 的 sort 参数被 LogawareReflectionHelper 反序列化成“类名→命名参数”，ReflectionClass 实例化 SimpleXMLElement 触发 XXE](web-php-framework-shopware-productstream-sort-reflection-instantiation-xxe.md) | verified | medium | 2026-12-13 |
| [Symfony 3.4 AbstractController::forward() 用户可控控制器名 RCE：控制器可为任意 PHP callable，forward(shell_exec, ["cmd"=>"id"]) 即执行任意 PHP 函数（Symfony Framework 3.4.*）](web-php-framework-symfony-abstractcontroller-forward-user-controller-callable-rce.md) | verified | medium | 2026-12-20 |
| [Symfony 调试模式 Profiler 暴露 /_profiler/open 任意文件读取：读 config/bootstrap.php 定位被改名的 .env](web-php-framework-symfony-debug-profiler-open-arbitrary-file-read.md) | verified | high | 2026-12-17 |
| [think-template fetch 模板路径可控：file:// 任意文件读取、上传图片当模板编译执行，phar:// 触发反序列化](web-php-framework-thinkphp-think-template-fetch-path-file-read-image-rce.md) | verified | medium | 2026-12-13 |
| [think-template 模板内容注入：{php}/原生 PHP/内置与符号标签在编译阶段被拼成 PHP 语句写缓存并 include 执行](web-php-framework-thinkphp-think-template-tag-content-injection-rce.md) | verified | medium | 2026-12-13 |
| [ThinkCMF 5.0.190111 后台分类别名 alias 单引号未过滤：闭合 route.php 数组注入 PHP 代码，include data/conf/route.php 触发 RCE（CVE-2019-7580）](web-php-framework-thinkcmf-admin-category-alias-route-php-injection-rce.md) | verified | high | 2026-12-18 |
| [ThinkCMF fetch 路由模板内容注入 RCE：a=fetch&content=<php> 写 Webshell](web-php-framework-thinkcmf-fetch-content-rce.md) | verified | high | 2026-11-17 |
| [ThinkCMF(ThinkPHP 3.2.3) sp_set_dynamic_config 合并 authoCode → S('sp_dynamic_config') 缓存写 PHP 文件：未授权 api/oauth/injectionAuthocode 入口 + %0a 跳出 // 注释，按 md5 缓存文件名直接访问执行](web-php-framework-thinkcmf-sp-set-dynamic-config-authocode-s-cache-newline-php-rce.md) | verified | high | 2026-12-15 |
| [ThinkPHP 3 模板 <php> 标签内 eval 用户变量：模板文件写法不当导致代码执行](web-php-framework-thinkphp32-php-tag-eval-template-rce.md) | verified | high | 2026-11-17 |
| [ThinkPHP 3.2 配置缓存 getshell：后台配置项存库后由 S('DB_CONFIG_DATA') 写入 Runtime/Temp 缓存文件，换行逃逸注释注入 PHP](web-php-framework-thinkphp32-config-cache-admin-setting-webshell.md) | verified | high | 2026-11-22 |
| [ThinkPHP 3.2.3 F()/S() 缓存内容写入 PHP 文件：runtime 可 Web 访问时直接成为 webshell](web-php-framework-thinkphp32-fs-cache-php-webshell.md) | verified | medium | 2026-11-17 |
| [ThinkPHP 3.2.3 parseTemplate is_file 直返 + 模板路径可控：骑士CMS 基础版 assign_resume_tpl 把上传 PNG 当模板编译包含，二次渲染保留 PHP 标签前台 RCE](web-php-framework-thinkphp32-parse-template-isfile-uploaded-image-rce.md) | verified | high | 2026-11-20 |
| [ThinkPHP 3.2.x assign 数组变量覆盖 _filename：ParseTemplateBehavior → File::load 的 extract(EXTR_OVERWRITE) 把模板 include 改成任意文件，配 runtime 日志投毒/上传 getshell](web-php-framework-thinkphp32-assign-filename-extract-overwrite-include.md) | verified | high | 2026-11-13 |
| [ThinkPHP 3.2.x cache 选项覆盖模板缓存 RCE：cid[cache][key]/[temp] 让 S() 写入 ParseTemplateBehavior 待 include 的 md5 缓存文件](web-php-framework-thinkphp32-cache-option-template-cache-include-rce.md) | verified | medium | 2026-11-09 |
| [ThinkPHP 3.2.x show()/fetch() 用户可控内容 RCE：原生 PHP 模板 eval 与 Think 引擎编译缓存 include（含 assign 覆盖 _content）](web-php-framework-thinkphp32-show-fetch-content-eval-rce.md) | verified | high | 2026-11-16 |
| [ThinkPHP 3.2（Onethink）用户昵称列表 S() 缓存 getshell：用户名注入换行 + 反引号命令 + // 注释，缓存文件名 onethink_<md5(md5(key))>.php，访问 ?c=命令执行](web-php-framework-thinkphp32-nickname-list-s-cache-username-injection-backtick.md) | verified | medium | 2026-12-21 |
| [ThinkPHP 3.x 控制器 public 辅助方法可被 URL 直接路由：未授权 postCurl SSRF file:// 读 config.php 到 into outfile getshell](web-php-framework-thinkphp3-public-helper-unauth-curl-file-config.md) | verified | high | 2026-11-18 |
| [ThinkPHP 5 think\Build::module 模块名代码注入：get[]=test;phpinfo();// 写出的 controller/Index.php 首行被拼成可执行 PHP，再用 __include_file 包含执行](web-php-framework-thinkphp-build-module-name-code-injection-controller-include.md) | verified | medium | 2026-11-18 |
| [ThinkPHP 5 日志泄露 safe_key 绕过入口限制 + _method=__construct filter 多段链：scandir 列目录、var_dump 回显数组、show_source 读文件](web-php-framework-thinkphp5-runtime-log-safekey-filter-chain-scandir.md) | verified | high | 2026-12-14 |
| [ThinkPHP 5.0.0-5.0.10 文件缓存 CRLF 注入：用户值写入 Cache::set 后突破 serialize 包裹，缓存 PHP 文件变 webshell](web-php-framework-thinkphp50-cache-set-crlf-php-file-injection.md) | verified | medium | 2026-11-17 |
| [ThinkPHP 5.0.15 invokefunction 写 WebShell：call_user_func_array 调 file_put_contents + 三次 URL 解码蚁剑编码器](web-php-framework-thinkphp-invokefunction-file-put-contents-webshell.md) | verified | high | 2026-11-07 |
| [ThinkPHP 5.0.x _method=__construct 过滤器注入：filter=call_user_func 执行任意零参函数、PHP5 assert 字符串代码执行、POST 体绕 URL 关键词 WAF](web-php-framework-thinkphp-5x-call-user-func-filter-post-rce.md) | verified | high | 2026-11-16 |
| [ThinkPHP 5.0.x 过滤器注入会话键投毒 + __include_file 包含 sess 文件：php://filter base64-decode 洗序列化外壳、filter[]=strrev 反序绕 WAF](web-php-framework-thinkphp-5x-session-key-include-base64-strrev-rce.md) | verified | high | 2026-11-16 |
| [ThinkPHP 5.1~5.2 全版本 RCE：_method=filter 把 Request::$filter 属性覆盖成 $_POST 数组，参数过滤时 call_user_func 执行参数值中的命令（需屏蔽 filter 未定义索引异常）](web-php-framework-thinkphp51-method-filter-property-overwrite-rce.md) | verified | high | 2026-12-18 |
| [ThinkPHP 5.x parseModuleAndClass 把反斜杠控制器名当类名实例化：Request::input 过滤器回调与 template File::write 写马等任意类方法调用](web-php-framework-thinkphp5x-parse-module-class-arbitrary-class-call.md) | verified | high | 2026-11-17 |
| [ThinkPHP 5.x RCE：invokefunction 任意函数调用与 captcha _method=__construct 过滤器注入](web-php-framework-thinkphp-5x-invokefunction-captcha-rce.md) | verified | medium | 2026-11-06 |
| [ThinkPHP 5.x Windows 宿主利用差异：url_convert 小写化 + Loader::autoload 的 IS_WIN 大小写校验令新类加载失败，改用启动已加载类（think\app/think\request）的跨平台 payload](web-php-framework-thinkphp5x-windows-urlconvert-autoload-case-preloaded-class-payload.md) | verified | medium | 2026-12-19 |
| [ThinkPHP 5.x 兼容模式 s 参数类名注入：.|think\config/get 未授权读取应用配置（database 账号口令等）](web-php-framework-thinkphp-s-param-config-get-unauth-read.md) | verified | high | 2026-11-17 |
| [ThinkPHP 6.0.0-6.0.1 会话 ID 直接拼成 sess_<id>.php：runtime/session 可 Web 访问时免穿越写可执行会话文件 getshell](web-php-framework-thinkphp6-sessionid-runtime-web-sess-php-webshell.md) | verified | medium | 2026-11-20 |
| [ThinkPHP 6.0.0-6.0.1 会话 ID 路径穿越任意文件写入：32 位 PHPSESSID 拼入 sess_ 文件名写入 public 目录](web-php-framework-thinkphp6-session-id-path-traversal-file-write.md) | verified | high | 2026-11-20 |
| [ThinkPHP 8 request_cache_key 含竖线时被拆成「键|函数名」并执行 $fun($key)：配置可控即任意 PHP 函数调用](web-php-framework-thinkphp-request-cache-key-pipe-function-call.md) | verified | high | 2026-12-13 |
| [ThinkPHP _method=__construct&filter[]=exec 命令通道：exec 无回显时用 wget 拉 webshell 落盘](web-php-framework-thinkphp-method-filter-exec-wget-webshell.md) | verified | high | 2026-11-18 |
| [ThinkPHP app_debug 开启且 runtime/log 可直读：按日期遍历日志泄露 SQL、请求参数与数据库连接信息](web-php-framework-thinkphp-runtime-log-web-exposure-app-debug.md) | verified | high | 2026-11-13 |
| [ThinkPHP fetchSql(true) 生成的未参数化 SQL 被 UNION 拼接：where 数组条件演变为 SQL 注入](web-php-framework-thinkphp-fetchsql-union-where-sqli.md) | verified | high | 2026-11-11 |
| [ThinkPHP RCE 写马被 WAF 剥离 $_REQUEST：base64 管道落盘绕过关键字过滤](web-php-framework-thinkphp-waf-request-keyword-base64-webshell.md) | verified | high | 2026-11-14 |
| [ThinkPHP View::display 模板源拼接注入：{$Request.get.f|$Request.get.c} 绕过黑名单执行 system](web-php-framework-thinkphp-view-display-template-source-injection.md) | verified | high | 2026-11-06 |
| [ThinkPHP 多文件操作端点组合链：new 建目录 + up 写文件 + mv 第二参数未校验目录穿越到 web 根](web-php-framework-thinkphp-file-op-endpoints-chain-traversal.md) | verified | high | 2026-12-13 |
| [ThinkPHP 调试页 + 单引号 SQL 报错：Whoops 环境变量泄露数据库账号口令与绝对路径](web-php-framework-thinkphp-debug-sql-error-env-credential-leak.md) | verified | medium | 2026-11-07 |
| [ThinkPHP 运行日志泄露激活 token 与短信验证码：任意账号激活与任意手机号绑定](web-php-framework-thinkphp-runtime-log-activation-token-sms-code-reuse.md) | verified | high | 2026-11-16 |
| [TP5 method RCE 无 __construct 改造链：_method=filter 注册过滤链，error_reporting 过渡出 phpinfo，Session::set 写会话后 Cookie::get/__include_file 包含执行](web-php-framework-thinkphp-5x-method-filter-chain-session-include.md) | verified | high | 2026-11-15 |
| [Yii OA SaveUpload::saveFile 扩展名白名单被整段注释 + 依赖忽略路由未授权：/salary/record/upload 等接口任意 PHP 上传 getshell](web-php-framework-yii-oa-saveupload-commented-extension-unauth-upload.md) | verified | high | 2026-11-11 |
| [Yii2 UploadedFile::saveAs 不做校验：客户端文件名直入保存路径导致任意脚本上传](web-php-framework-yii2-uploadedfile-saveas-unfiltered.md) | verified | high | 2026-11-05 |
| [主机上有可执行的 drush 时直接重置 Drupal 管理员口令进后台；Drupal 8 已移除 PHP filter，需先从官方源装 php 模块再在内容里写一句话](web-php-framework-drupal-drush-reset-password-php-filter-module-webshell.md) | verified | medium | 2026-11-08 |
| [科迈 RAS 4.0 安装程序硬编码管理员账户密码：RAS_admin/RASCOM 可直登并配合 RDP 进入主机](web-php-framework-comexe-ras4-hardcoded-admin-password.md) | verified | high | 2026-11-17 |
| [蝉知 CMS 后台模板编辑文件验证绕过：公众号原始ID 目录穿越上传创建 fdbe.txt 目录，编辑模板写入 PHP 木马](web-php-framework-chanzhi-wechat-qrcode-traversal-file-validation-bypass-template-rce.md) | verified | high | 2026-11-17 |
| [蝉知 CMS 重要操作验证方式降级绕过：切换为自设密保问题验证后编辑模板 Getshell](web-php-framework-chanzhi-important-operation-verification-switch-template-rce.md) | verified | high | 2026-11-17 |
| [骑士CMS 6.0.48 前台 assign_resume_tpl：tpl 传非文件让 fetch 的 E() 把 payload 写进 Runtime 日志，再包含日志执行 PHP（任意文件包含 RCE）](web-php-framework-74cms-assign-resume-tpl-fetch-e-log-poison-include-rce.md) | verified | high | 2026-11-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
