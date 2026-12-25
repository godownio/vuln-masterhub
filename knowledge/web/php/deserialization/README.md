# PHP 反序列化

## 这层是什么

POP 链、魔术方法、Phar 反序列化。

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
| [$_GET 已 URL 解码使 str_replace('%') 黑名单失效：%00 空字节构造私有属性直达 unserialize→eval](web-php-deserialization-get-url-decode-percent-filter-null-byte.md) | verified | medium | 2026-12-10 |
| [__unserialize 里把 $_GET 当可变函数 + array_shift 取出 callable 数组：一步进到 __toString，再用可变类/可变方法调 ReflectionFunction::invokeArgs](web-php-deserialization-unserialize-get-variable-function-array-shift-callable.md) | verified | medium | 2026-11-09 |
| [__wakeup 里抛异常也拦不住反序列化：异常展开后对象析构仍执行 __destruct，静态标志位绕过第一轮分支直接进 sink](web-php-deserialization-wakeup-throw-still-destruct.md) | draft | medium | 2026-11-09 |
| [CakePHP 3.x/4.x 反序列化 POP 链：Symfony Process::__destruct → ORM\Table::__call → BehaviorRegistry::call → ServerShell system / CallbackStatement callback](web-php-deserialization-cakephp3-4-process-behaviorregistry-rce.md) | verified | medium | 2026-11-17 |
| [CakePHP 5.1.4 新 POP 链：RejectedPromise::__destruct 字符串拼接 → ConstTypeNode::__toString → ORM\Table::__call → BehaviorRegistry::call 任意无参方法 → PHPUnit MockClass::generate 的 eval](web-php-deserialization-cakephp5-rejectedpromise-behaviorregistry-mockclass-eval.md) | verified | medium | 2026-11-07 |
| [CakePHP 5.x 反序列化中转变体：RejectedPromise 拼接触发 Cake\Http\Response::__toString，stream->rewind() 调入 Table::__call → BehaviorRegistry → MockClass eval](web-php-deserialization-cakephp5-rejectedpromise-response-rewind-mockclass-eval.md) | verified | high | 2026-12-12 |
| [Craft CMS CVE-2025-32432：generate-transform 的 handle 数组流入 Yii createObject，借 FnStream 析构调用任意函数](web-php-deserialization-craft-cms-cve-2025-32432-yii-createobject-fnstream.md) | verified | medium | 2026-11-07 |
| [CRMEB v5 前台 phar 反序列化 RCE（CVE-2024-6944）：头像上传 gzip phar，/api/image_base64 嵌套前缀还原 phar:// 触发 PhpSpreadsheet Cells→ThinkPHP 日志链 eval 写马](web-php-deserialization-crmeb-image-base64-phar-cells-thinkphp-display-rce.md) | verified | high | 2026-12-13 |
| [Dropbox：phar 触发 User::__destruct 调未定义 close，FileList::__call 动态调用 File::close 读取任意文件并由 __destruct 回显](web-php-deserialization-dropbox-phar-destruct-call-file-read.md) | verified | high | 2026-11-14 |
| [Drupal 7 Services 模块 REST 解析器 application/vnd.php.serialized 直接 unserialize 请求体 → SelectQueryExtender 包 DatabaseCondition 对象使 user/login 的用户名条件 compile 成子查询 SQL：UNION 替换管理员密码哈希登录、读任意库表](web-php-deserialization-drupal-services-php-serialized-unserialize-sqli.md) | verified | high | 2026-12-22 |
| [Drupal 7 Services 模块反序列化 → DrupalCacheArray(ThemeRegistry) 缓存投毒 services:<endpoint>:resources：把 endpoint action 的 callback 改为 file_put_contents，POST filename/data 写 webshell 后恢复原缓存](web-php-deserialization-drupal-services-cache-poison-endpoint-callback-file-put-contents-rce.md) | verified | medium | 2026-12-22 |
| [Drupal 7 二阶 POP 链：DrupalCacheArray::__destruct → cache_set 写任意缓存表（cache_form）→ system/ajax 的 form_build_id 触发 drupal_process_form 的 #process/#attached 回调 RCE](web-php-deserialization-drupal-cachearray-destruct-cache-form-process-attached-pop-rce.md) | verified | high | 2026-12-18 |
| [Drupal 8 CVE-2017-6920：配置同步 Single import 的 YAML 解析接受 !php/object 标签直接实例化对象，Guzzle FnStream→HandlerStack resolve 链 system 执行命令](web-php-deserialization-drupal-cve-2017-6920-yaml-php-object-tag-guzzle-fnstream-rce.md) | verified | high | 2026-12-15 |
| [Drupal 8 CVE-2019-6340：REST HAL JSON 的 link.options 反序列化，Guzzle FnStream/HandlerStack 链未授权 RCE](web-php-deserialization-drupal-cve-2019-6340-hal-json-guzzle-fnstream-rce.md) | verified | high | 2026-11-11 |
| [easy_serialize_php：filter 删除关键字造成键名逃逸与键值逃逸，改写 img 读取任意文件](web-php-deserialization-easy-serialize-php-key-name-value-escape.md) | verified | high | 2026-11-14 |
| [extract($_POST) 覆盖同名变量跳过「同值即 die」分支，再用 __wakeup 把属性赋成未定义全局（null）让严格比较成立](web-php-deserialization-extract-overwrite-gate-undefined-global-null-compare.md) | verified | high | 2026-11-08 |
| [Fat-Free Framework POP 链：CLI\Agent::__destruct 回调调用 + DB\SQL\Mapper::__call 返回 system](web-php-deserialization-f3-cli-agent-destruct-mapper-call-system-rce.md) | verified | high | 2026-11-18 |
| [file_get_contents 读 DB 存储路径二阶触发 phar 反序列化：substr 前缀检查大小写敏感被 Phar:// 绕过，Guzzle FileCookieJar 析构写 webshell](web-php-deserialization-phar-file-get-contents-db-path-case-bypass-guzzle-filecookiejar-webshell.md) | verified | high | 2026-12-19 |
| [fileowner() 直接作用于用户可控路径触发 phar:// 反序列化（图片信息查看器场景）](web-php-deserialization-fileowner-phar-trigger-photogallery.md) | verified | high | 2026-11-08 |
| [GatewayWorker session 反序列化 + Composer autoload 文件包含：低权限 worker 触发 root 进程加载恶意类](web-php-deserialization-gatewayworker-session-autoload-file-include-root.md) | verified | high | 2026-11-07 |
| [GuzzleHttp\Psr7\FnStream 析构 gadget：__destruct 无参调用 _fn_close，绕过 __wakeup 经 DI/对象构造注入触发](web-php-deserialization-guzzle-fnstream-destruct-callable-gadget.md) | verified | high | 2026-11-07 |
| [HTTP 响应缓存落盘 PHAR + 可控 file_get_contents(phar://) 反序列化：GET 缓存 body.cache 充当任意文件写，Monolog SyslogUdpHandler/BufferHandler POP 链 RCE](web-php-deserialization-http-cache-phar-file-get-contents-monolog-rce.md) | verified | high | 2026-12-20 |
| [Insert 注入改写序列化属性列触发二阶反序列化：图片 attr 字段落库后被 show 页反序列化，helper __destruct 任意文件读取](web-php-deserialization-sqli-serialized-attr-column-second-order-file-read.md) | verified | high | 2026-12-14 |
| [Joomla 3 JDatabaseDriverMysqli + SimplePie 反序列化 RCE（CVE-2015-8562 变体）：disconnectHandlers 调 init 再以 assert 执行 feed_url](web-php-deserialization-joomla3-mysqli-simplepie-assert-rce.md) | verified | high | 2026-11-09 |
| [Joomla 3.0.0-3.4.6 登录表单会话注入 RCE：登录失败写 session + 可逆 NUL 替换逃逸接 Mysqli/SimplePie 链](web-php-deserialization-joomla3-login-session-null-replace-rce.md) | verified | high | 2026-12-14 |
| [Joomla 4 FormattedtextLogger __destruct 任意文件写入：path/format 可控，写日志头到 Web 目录](web-php-deserialization-joomla4-formattedtextlogger-file-write.md) | verified | medium | 2026-11-09 |
| [Joomla SqliteDriver 析构 + PHPMailer sendmailSend：反序列化链经 popen/tee 写 WebShell](web-php-deserialization-joomla-phpmailer-sendmail-file-write.md) | verified | high | 2026-11-05 |
| [Joomla 数据库 session 表注入触发反序列化：改 data 字段为 joomla|Base64 序列化串并重放 Cookie](web-php-deserialization-joomla-db-session-unserialize.md) | verified | high | 2026-11-09 |
| [KiteCMS PHAR 反序列化：图片后缀上传 phar + 多处 is_dir/phar:// 触发 TP5.1 Windows→Pivot→withAttr 链](web-php-deserialization-kitecms-phar-is-dir-upload-path-thinkphp5-rce.md) | verified | high | 2026-11-13 |
| [Laminas 反序列化 POP 链：Logger __destruct 经 Navigation __call 与 ServiceManager factories 调用 file_put_contents 写 webshell](web-php-deserialization-laminas-log-navigation-servicemanager-filewrite-webshell.md) | verified | medium | 2026-11-18 |
| [Laminas/Zend 框架反序列化 POP 链：Logger __destruct 经 Mail shutdown 与 PhpRenderer::__call 调用任意 callable 或写配置 getshell](web-php-deserialization-laminas-log-phprenderer-call-helper-rce-webshell.md) | verified | high | 2026-11-18 |
| [Laravel 11.x 反序列化 POP 链（CVE-2024-40075）：Monolog GroupHandler→Psy Hoa Stream→Termwind Element→Styles::format 任意函数写 WebShell](web-php-deserialization-laravel11-monolog-termwind-file-write.md) | verified | medium | 2026-11-08 |
| [Laravel 5.1 POP 链：ObjectStateToken __toString → Validator __call → EvalLoader::load eval 代码](web-php-deserialization-laravel51-objectstatetoken-validator-evalloader-eval.md) | verified | medium | 2026-11-15 |
| [Laravel 5.1 POP 链：WindowsPipes __destruct → View __toString → ValidGenerator __call 调 system](web-php-deserialization-laravel51-windowspipes-view-validgenerator-system.md) | verified | high | 2026-11-15 |
| [Laravel 5.1 POP 链：WindowsPipes → View → DatabaseManager __call 经 makeConnection call_user_func 执行命令](web-php-deserialization-laravel51-windowspipes-view-databasemanager-call-user-func.md) | verified | high | 2026-11-15 |
| [Laravel 5.4 POP 链：PendingBroadcast::__destruct → Bus\Dispatcher::dispatchToQueue 的 queueResolver 设为 [EvalLoader, load] → Mockery EvalLoader eval 任意 PHP 代码](web-php-deserialization-laravel54-pendingbroadcast-bus-dispatcher-evalloader-eval.md) | verified | high | 2026-11-16 |
| [Laravel 5.4 POP 链：PendingBroadcast::__destruct → Events\Dispatcher::dispatch → getListeners 取 listeners 可控数组 → $listener($event) 任意函数调用](web-php-deserialization-laravel54-pendingbroadcast-events-dispatcher-listener-rce.md) | verified | high | 2026-11-16 |
| [Laravel 5.4 POP 链：PendingBroadcast::__destruct → Support\Manager::__call → driver/createDriver → callCustomCreator 调 customCreators 回调执行命令](web-php-deserialization-laravel54-pendingbroadcast-manager-customcreators-rce.md) | verified | high | 2026-11-16 |
| [Laravel 5.4 POP 链：PendingBroadcast::__destruct → Validator::__call 空规则名 extensions 空键回调 system → call_user_func_array 执行命令](web-php-deserialization-laravel54-pendingbroadcast-validator-extensions-call-rce.md) | verified | high | 2026-11-17 |
| [Laravel 5.4.* POP 链 PendingBroadcast→Faker Generator::__call→call_user_func_array，并用 R 引用 + Symfony CollectionConfigurator 析构写回对冲 Generator::__wakeup](web-php-deserialization-laravel54-pendingbroadcast-faker-wakeup-reference-bypass.md) | verified | high | 2026-11-15 |
| [Laravel 5.7 ImportConfigurator 析构 + Faker Generator format：formatters[addCollection]=system 经 call_user_func_array 执行命令](web-php-deserialization-laravel57-importconfigurator-faker-generator-format-system.md) | verified | medium | 2026-11-22 |
| [Laravel 5.7 PendingCommand POP 链：__destruct→run→app[Kernel]->call 经 Container resolve 与 BoundMethod.call 落到 call_user_func_array(system)](web-php-deserialization-laravel57-pendingcommand-application-boundmethod-system-rce.md) | verified | high | 2026-11-16 |
| [Laravel 5.7 ValidGenerator 借 validator=[PendingCommand,run] 触发 PendingCommand::run，复用容器 call 链执行 system](web-php-deserialization-laravel57-validgenerator-pendingcommand-run-trigger.md) | verified | medium | 2026-11-22 |
| [Laravel 5.7 字符逃逸投递 POP 链：PendingResourceRegistration::__destruct 经 Faker Generator(validG)→ValidGenerator::format 的 call_user_func_array 执行 system](web-php-deserialization-laravel57-pendingresourceregistration-faker-validgen-system-char-escape.md) | verified | medium | 2026-11-21 |
| [Laravel 8.32.1 POP 链 eval：ImportConfigurator __destruct → ValidGenerator __call → DefaultGenerator 返回 MockDefinition → Mockery EvalLoader::load eval 任意 PHP 代码](web-php-deserialization-laravel832-importconfigurator-validgenerator-evalloader-eval.md) | verified | high | 2026-11-17 |
| [Laravel 8.32.1 POP 链：Symfony ImportConfigurator __destruct → Faker ValidGenerator __call → DefaultGenerator __call 得到任意函数调用并 system 执行命令](web-php-deserialization-laravel832-importconfigurator-validgenerator-call-user-func-system.md) | verified | high | 2026-11-17 |
| [Laravel 8.x POP 链：PendingCommand::__destruct 经 Container::make/resolve 的 extenders 回调 system 命令执行](web-php-deserialization-laravel8-pendingcommand-container-extenders-system-rce.md) | verified | high | 2026-11-16 |
| [Laravel 9.1.8 POP 链：GuzzleHttp FileCookieJar::__destruct 经 save 把伪造 Cookie JSON 写入任意文件拿 WebShell（CVE-2022-30779）](web-php-deserialization-laravel918-guzzle-filecookiejar-save-file-write.md) | verified | high | 2026-11-15 |
| [Laravel 9.1.8 POP 链：PendingBroadcast 转 Faker Generator::__call 调 call_user_func_array 执行 system，用 R 引用 + SMimePart::__wakeup 反射写回对冲 Generator::__wakeup](web-php-deserialization-laravel918-pendingbroadcast-faker-smimepart-wakeup-reference-rce.md) | verified | high | 2026-11-15 |
| [Laravel 9.1.8 POP 链：PendingBroadcast::__destruct 经 Bus Dispatcher 的 dispatchToQueue 调 call_user_func 命令执行（CVE-2022-30778）](web-php-deserialization-laravel918-pendingbroadcast-queue-dispatcher-call-user-func-rce.md) | verified | high | 2026-11-15 |
| [Laravel 9.1.8 POP 链：PendingResourceRegistration::__destruct 经 register 转 Faker Generator::__call 调 file_put_contents 写 WebShell，用 R 引用 + SMimePart::__wakeup 绕过 formatters 置空](web-php-deserialization-laravel918-pendingresourceregistration-faker-file-put-contents.md) | verified | high | 2026-11-15 |
| [Laravel PHAR 反序列化 Getshell：上传 GIF 头 PHAR 后用 path/filename 拼 phar:// 触发 file_exists，经 PendingBroadcast→Faker Generator POP 链执行 system](web-php-deserialization-laravel-pendingbroadcast-faker-phar-upload-file-exists.md) | verified | high | 2026-12-20 |
| [Laravel POP 链挖掘：ImportConfigurator::__destruct 经 QueueManager::connection→resolve→getConnector 的 call_user_func，借 ClosureWrapper/CallbackHandler 落地任意函数与单参命令执行](web-php-deserialization-laravel-queuemanager-getconnector-call-user-func-pop.md) | verified | high | 2026-11-21 |
| [Laravel Reverb 经 Redis Pub/Sub 消息触发的无限制 unserialize 对象注入（CVE-2026-23524）](web-php-deserialization-laravel-reverb-redis-unserialize.md) | verified | medium | 2026-11-05 |
| [libxml<2.9 XXE 外部实体直指 phar://：文件读取入口升级为 PHAR 反序列化，接 ThinkPHP 5.0 POP 链写 shell](web-php-deserialization-xxe-entity-phar-thinkphp50-webshell.md) | verified | high | 2026-11-16 |
| [LightCMS catchImage 抓图响应体被当作 URL：外层 http URL 返回内层 phar:// 字符串触发 file_get_contents 反序列化 RCE](web-php-deserialization-lightcms-catchimage-phar-url-in-url-rce.md) | verified | high | 2026-11-17 |
| [Magento 后台 WYSIWYG 图片控制器 ___directive 参数解码后进 image adapter open() → getimagesize 触发 phar:// 反序列化 RCE](web-php-deserialization-magento-wysiwyg-directive-phar-getimagesize.md) | verified | high | 2026-12-15 |
| [mb_strpos 多字节偏移逃逸注入 read_file 对象获取 php://filter 文件读取，再用 CVE-2024-2961 升级 RCE](web-php-deserialization-mbstrpos-escape-cnext-file-read-rce.md) | verified | medium | 2026-12-13 |
| [Moodle Shibboleth 未授权反序列化 RCE（CVE-2021-36394）：grade report 写 session 文件 + SOAP LogoutNotification 触发](web-php-deserialization-moodle-shibboleth-session-unserialize-rce.md) | verified | high | 2026-11-16 |
| [MSSQL 全角兼容字符归一化绕过入库正则：$s℮rializedobject$ 入库变 $serializedobject$，读出命中 unserialize 前缀](web-php-deserialization-mssql-fullwidth-unicode-fold-regex-bypass-unserialize.md) | verified | medium | 2026-12-18 |
| [MyBB <= 1.8.3 未授权 RCE：mybb[forumread] Cookie 直接反序列化，借 GMP 类型混淆改写第 5 个对象 $templates->cache 后模板 eval 注入](web-php-deserialization-mybb-cookie-forumread-gmp-template-eval-rce.md) | verified | medium | 2026-12-14 |
| [MyuCMS ≤2.2.1 前台图片上传 + 任意文件下载 is_file 触发 PHAR 反序列化：ThinkPHP 5.0.x 链任意文件删除](web-php-deserialization-myucms-download-is-file-phar-thinkphp50-file-delete.md) | verified | medium | 2026-12-14 |
| [OkayCMS 2.3.4 未授权 Cookie 反序列化（CVE-2019-16885）：price_filter/comparison 入口经 Smarty __destruct→releaseLock 删除任意文件](web-php-deserialization-okaycms-cookie-smarty-release-lock-file-delete.md) | verified | high | 2026-12-14 |
| [Phar 上传 + POP 链：__wakeup 的 preg_match 把对象当字符串触发 __toString，经 __call/call_user_func_array 调 Action::run 用 include(php://filter) 读 flag](web-php-deserialization-phar-wakeup-pregmatch-tostring-call-include-filter.md) | verified | high | 2026-11-15 |
| [phar 二进制无法直接上传时的落盘解法：把 phar 编成 =XX=00 文本塞进 session 文件，copy 到固定路径后用 base64/quoted-printable/iconv 多级 php://filter 还原再 phar:// 触发反序列化](web-php-deserialization-session-progress-phar-quotedprintable-filter-decode.md) | verified | medium | 2026-11-09 |
| [PHAR 元数据反序列化：setMetadata(new 触发类) 构造 phar、stub 写 GIF89a<?php __HALT_COMPILER(); ?> 过图片头检查，上传成 avatar.gif 后再用 phar:// 路径走 file_get_contents 触发反序列化 __destruct](web-php-deserialization-phar-metadata-gif89a-stub-upload-file-get-contents-trigger.md) | verified | medium | 2026-12-21 |
| [PHAR 前缀过滤绕过：compress.bzip2://、compress.zlib://、php://filter/resource= 去掉外层前缀后仍进入 phar](web-php-deserialization-phar-prefix-wrapper-bypass.md) | verified | high | 2026-11-08 |
| [Phar 反序列化 RCE 链：php://filter 包裹绕过 ^phar:// 前缀检查 + 字符受限 eval + __halt_compiler 截断 + gzip 绕过上传内容检测](web-php-deserialization-phar-prefix-filter-halt-compiler-rce.md) | verified | high | 2026-11-08 |
| [PHAR 反序列化任意文件删除：file_exists 用户可控路径触发 phar://，SwiftMailer TemporaryFileByteStream::__destruct 执行 unlink](web-php-deserialization-swiftmailer-temporaryfilebytestream-phar-file-delete.md) | verified | high | 2026-12-20 |
| [PHAR 反序列化冷门触发面：MySQL 客户端 LOAD DATA LOCAL INFILE 'phar://' 读取本地文件，配合伪造 MySQL 服务端下发文件名实现二次反序列化](web-php-deserialization-mysql-local-infile-phar-trigger-rogue-server.md) | verified | high | 2026-12-14 |
| [Phar 反序列化后缀绕过：GIF8 stub 过图片头 + phar 内层 .php 过包含检查](web-php-deserialization-phar-gif8-stub-inner-php-suffix-bypass.md) | verified | high | 2026-11-06 |
| [PHAR 反序列化源码调用链与冷门触发面：ZipArchive::extractTo、PDO pgsqlCopyFromFile/ToFile 等 php_stream_open_wrapper 调用者](web-php-deserialization-phar-sourcechain-zip-pgsql-sinks.md) | verified | high | 2026-11-08 |
| [PHAR 反序列化落地链：zip/txt 附件上传点投递 phar，删除目录方法 rmdirr() 内 file_exists 触发 ThinkPHP 5.1.41 链 RCE](web-php-deserialization-phar-file-exists-rmdirr-zip-upload-thinkphp51-rce.md) | verified | high | 2026-11-15 |
| [PHAR 反序列化：file_exists 传 phar:// 触发 metadata 反序列化，__destruct echo → __toString 读嵌套属性 → __get → file_get_contents 的 POP 链读任意文件](web-php-deserialization-phar-file-exists-destruct-tostring-get-file-get-contents.md) | verified | high | 2026-12-19 |
| [PHAR 反序列化：上传图片后缀文件经 file_get_contents phar:// 触发 POP 链](web-php-deserialization-phar-read-uploaded-image-pop-chain.md) | verified | high | 2026-11-06 |
| [PHAR 反序列化：任意后缀上传文件经 phar:// 触发 __wakeup eval RCE](web-php-deserialization-phar-upload-jpg-wakeup-eval.md) | verified | high | 2026-11-05 |
| [PHAR 触发面：finfo_file / finfo_buffer / mime_content_type 经 _php_finfo_get_type 调 php_stream_open_wrapper_ex，传 phar://（或 php://filter 包裹）即触发元数据反序列化](web-php-deserialization-finfo-file-buffer-mime-content-type-phar-trigger.md) | verified | medium | 2026-12-15 |
| [phar:// 单次 str_replace 剥离绕过：phphar://ar:// 在一次替换后重新拼出 phar:// 包装器](web-php-deserialization-phar-single-strreplace-nested-prefix-bypass.md) | verified | high | 2026-12-13 |
| [PHP 7.1+ 反序列化公有字段名直接赋值 private/protected 属性：免 \x00 前缀构造对象](web-php-deserialization-public-name-private-property-assign.md) | verified | high | 2026-11-09 |
| [PHP 8 Serializable 接口嵌套反序列化继承 var_hash 导致 UAF](web-php-deserialization-serializable-nested-unserialize-var-hash-uaf.md) | verified | medium | 2026-11-05 |
| [PHP __PHP_Incomplete_Class 往返序列化差异：绕过 serialize(unserialize($x)) != $x 校验并任意文件读取](web-php-deserialization-incomplete-class-roundtrip-bypass.md) | verified | high | 2026-11-07 |
| [PHP __sleep 返回属性名受控：用 \0父类名\0属性名 把父类私有属性带进 serialize() 输出](web-php-deserialization-sleep-controlled-name-private-property-leak.md) | verified | medium | 2026-12-13 |
| [PHP __toString 链 RCE：Cookie 反序列化 Article→ArticleBody→Debug→User::save 动态函数调用（echo $r->body->title 触发）](web-php-deserialization-tostring-articlebody-debug-user-save-rce.md) | verified | high | 2026-12-18 |
| [PHP __wakeup 属性数绕过（CVE-2016-7124）：序列化声明属性数大于实际即跳过重置](web-php-deserialization-wakeup-property-count-bypass.md) | verified | high | 2026-11-06 |
| [PHP __wakeup 重置失效：属性引用别名（R:2）让 __destruct 写回命令后 eval](web-php-deserialization-wakeup-reference-alias-bypass.md) | verified | high | 2026-11-06 |
| [PHP Error/Exception 内置类绕过 md5/sha1 强比较：__toString 同串不同对象 + eval 执行 payload](web-php-deserialization-error-exception-tostring-hash-bypass.md) | verified | high | 2026-11-06 |
| [PHP ez_uns 三合一链：serialize/unserialize 尾部空格差异 + 重复键 GC 触发 __destruct + php://filter 目录穿越 include](web-php-deserialization-ez-uns-trailing-space-gc-php-filter-traversal.md) | verified | high | 2026-11-06 |
| [PHP GMP 反序列化类型混淆（PHP 5.6 < 5.6.30）：C:3:"GMP" 载荷把对象槽改成整数 ZVAL，经 Z_OBJ_P 选中对象库任意对象改写属性](web-php-deserialization-gmp-unserialize-type-confusion-object-property-write.md) | verified | medium | 2026-12-14 |
| [PHP include 解析压缩 phar 容器绕过关键字过滤并写马](web-php-deserialization-compressed-phar-include-bypass.md) | verified | medium | 2026-11-05 |
| [PHP mb_strpos/mb_substr 多字节偏移差异导致字符逃逸：绕过方括号黑名单注入序列化数据](web-php-deserialization-mbstrpos-mbsubstr-multibyte-offset-escape.md) | verified | medium | 2026-11-06 |
| [PHP phar getimagesize 触发：SSRF 上传 GIF89a 伪装的 phar 作 avatar.gif 到 md5 沙箱，check 模式 getimagesize(phar://) 反序列化元数据，__destruct include_once 属性路径执行代码](web-php-deserialization-phar-getimagesize-sandbox-upload-include-once-rce.md) | verified | medium | 2026-12-19 |
| [PHP phar metadata 经 is_dir 触发反序列化：__destruct→__invoke 任意方法调用落到 simplexml_load_string(LIBXML_NOENT) XXE 读文件](web-php-deserialization-phar-invoke-arbitrary-method-simplexml-xxe.md) | verified | high | 2026-11-14 |
| [PHP Phar 伪装成完整合法 JPEG：整幅图像嵌入 stub 的 __HALT_COMPILER() 之前，同时通过 file/mime/getimagesize 检测且 phar:// 仍可打开](web-php-deserialization-phar-valid-jpeg-stub-getimagesize-bypass.md) | verified | high | 2026-12-20 |
| [PHP POP 链任意文件删除：echo 触发 __toString，$this->obj->Delete() 同名方法被反序列化替换为含 unlink 的类，cache_file 路径穿越删文件](web-php-deserialization-pop-tostring-samename-method-unlink-file-delete.md) | verified | medium | 2026-11-18 |
| [PHP POP 链：__destruct 回显触发 __toString，__call 克隆参数引出 __clone→__isset→__invoke 读文件](web-php-deserialization-pop-clone-isset-invoke-file-read.md) | verified | medium | 2026-12-12 |
| [PHP POP 链：__destruct 调属性函数触发 __invoke，赋值触发 __set 把可控值当方法名，eval(对象) 经 __toString 执行代码](web-php-deserialization-destruct-invoke-set-dynamic-method-eval-object-tostring.md) | verified | medium | 2026-12-13 |
| [PHP POP 链：__destruct→render→htmlspecialchars 触发 __toString→method_exists→FileReader 读文件](web-php-deserialization-destruct-tostring-htmlspecialchars-file-read.md) | verified | high | 2026-11-06 |
| [PHP POP 链：__wakeup 的 echo 触发 __toString，__toString 读数组深层属性触发 __get，__get 变量函数调用触发 __invoke 用 file_get_contents 读 flag](web-php-deserialization-gambler-wakeup-tostring-get-invoke-file-read.md) | verified | high | 2026-11-16 |
| [PHP POP 链：__wakeup 的 preg_match 把对象转字符串，经 __toString→__get→is_callable→__invoke 读取任意文件](web-php-deserialization-wakeup-pregmatch-tostring-get-invoke-read.md) | verified | high | 2026-11-06 |
| [PHP POP 链：双 md5 0e 弱比较触发 __set 回调链到 system](web-php-deserialization-double-md5-weak-compare-pop-chain.md) | verified | high | 2026-11-06 |
| [PHP Session 反序列化 S 类型十六进制转义：把 admin 藏进 \61\64\6d\69\6e 绕过检测](web-php-deserialization-session-s-hex-escape-admin-forge.md) | verified | medium | 2026-11-06 |
| [PHP session 处理器不一致注入 SoapClient：CRLF 头注入 + 本地 SSRF 把 flag 写回攻击者 session](web-php-deserialization-session-soapclient-crlf-ssrf.md) | verified | high | 2026-11-06 |
| [PHP Session 文件注入 + 敏感函数名 str_replace 置空：声明长度失配致 session 反序列化边界逃逸，S 十六进制转义藏 eval 触发 __destruct RCE](web-php-deserialization-session-file-str-replace-blacklist-shortening-escape.md) | verified | high | 2026-12-13 |
| [PHP str_ireplace("\0","00") 变长逃逸：NUL 膨胀同时补齐 S 十六进制转义构造 "\0key\0"，__destruct→__toString→数组可调用触发 readflag](web-php-deserialization-null-to-00-lengthening-hex-escape-callable.md) | verified | medium | 2026-12-13 |
| [PHP 原生类 Error/Exception 的 __toString XSS：echo 反序列化对象把 message 注入 HTML 盲打 Cookie](web-php-native-class-error-exception-tostring-xss.md) | verified | high | 2026-11-11 |
| [PHP 原生类 SoapClient SSRF：反序列化后调用不存在方法触发 __call，user_agent 换行伪造内网请求](web-php-native-class-soapclient-call-ssrf-crlf.md) | verified | high | 2026-11-11 |
| [PHP 原生类目录读取 POP 链：array_walk 以属性名为类名任意实例化 FilesystemIterator 遍历找 flag](web-php-deserialization-native-class-array-walk-directory-read.md) | verified | medium | 2026-11-06 |
| [PHP 反序列化 __destruct 校验"值严格不等但 md5 相等"：用 INF/整数让字符串与非字符串的 md5 输入同形](web-php-deserialization-md5-strict-scalar-type-juggle-inf-int.md) | verified | high | 2026-12-13 |
| [PHP 反序列化 __destruct 直连 system：base64 编码的 data 参数触发命令执行并写 eval WebShell](web-php-deserialization-destruct-system-webshell-base64.md) | verified | high | 2026-11-07 |
| [PHP 反序列化 __destruct→__call→__get 方法名映射桥：调用上传处理的 copy 把图片马落地为 PHP](web-php-deserialization-call-get-method-map-upload-copy-image-webshell.md) | verified | high | 2026-12-13 |
| [PHP 反序列化 echo 触发 __toString 文件读取：unserialize 返回值被直接输出时，构造带 __toString 的类实例并让 file 属性指向目标文件即经 file_get_contents 读出](web-php-deserialization-echo-unserialize-tostring-file-get-contents.md) | verified | medium | 2026-12-20 |
| [PHP 反序列化 EXP：ReflectionClass 改写私有属性触发 __destruct 到 __toString 读文件](web-php-deserialization-reflection-private-property-payload.md) | verified | high | 2026-11-05 |
| [PHP 反序列化 Maker 链：__toString → getInstance 动态 new SplFileObject + php://filter 读源码](web-php-deserialization-maker-splfileobject-php-filter-read.md) | verified | high | 2026-11-07 |
| [PHP 反序列化 POP 链写入临时 PHP 文件后立即 unlink：并发请求抢在删除前访问执行](web-php-deserialization-write-unlink-transient-file-race-rce.md) | verified | medium | 2026-12-13 |
| [PHP 反序列化 POP 链新跳板：__wakeup 里的 var_dump 触发 __debugInfo，再经 echo 触发 __toString 读取环境变量](web-php-deserialization-wakeup-vardump-debuginfo-tostring-env.md) | verified | medium | 2026-11-09 |
| [PHP 反序列化 POP 链：__destruct→fetch→FileLogger 写任意路径 WebShell](web-php-deserialization-pop-filelogger-webshell.md) | verified | high | 2026-11-05 |
| [PHP 反序列化 POP 链：__wakeup 调属性 → __invoke → __toString → file_put_contents，hexdump 的 ASCII 列保留 <?= 短标签使写入文件仍可执行](web-php-deserialization-pop-hexdump-ascii-column-php-shorttag-webshell.md) | verified | high | 2026-11-07 |
| [PHP 反序列化 POP 链：__wakeup→get_flag→对象字符串拼接触发 __toString→system 命令执行](web-php-deserialization-pop-wakeup-tostring-system-rce.md) | verified | high | 2026-11-08 |
| [PHP 反序列化 PromoManager __destruct 篡改 session 余额购买 flag](web-php-deserialization-destruct-session-balance-forge.md) | verified | high | 2026-11-06 |
| [PHP 反序列化 S 十六进制 \00 缩短长度逃逸：preg_replace 把 s 换成 S 后改写 Location 注入 __toString→__get 读文件](web-php-deserialization-s-hex-null-shortening-location-escape.md) | verified | high | 2026-11-17 |
| [PHP 反序列化 S 十六进制转义绕过属性值字母黑名单执行 passthru](web-php-deserialization-s-hex-letter-blacklist-eval.md) | verified | medium | 2026-11-06 |
| [PHP 反序列化变长字符逃逸：str_replace 短替换长 + Frieren/Himmel/Fern/Stark POP 链到 eval RCE](web-php-deserialization-str-replace-length-lengthening-pop-eval.md) | verified | high | 2026-11-06 |
| [PHP 反序列化后 throw 阻断析构：利用序列化数组重复索引与 GC 根缓冲强制垃圾回收，在异常终止前触发 __destruct 续接 POP 链](web-php-deserialization-duplicate-array-index-forced-gc-destruct.md) | verified | medium | 2026-11-16 |
| [PHP 反序列化四跳 POP 链：__destruct echo 触发 __toString、__toString 写未定义属性触发 __set、__set 调用变量函数触发 __invoke 到 system](web-php-deserialization-destruct-tostring-set-invoke-pop-system.md) | verified | medium | 2026-11-08 |
| [PHP 反序列化引用 R 绑定回调数组：__construct 重置 processor 后 action[0] 跟随引用执行任意方法](web-php-deserialization-reference-callback-array-constructor-reset.md) | verified | medium | 2026-11-06 |
| [PHP 反序列化提前析构：畸形序列化串/重复键/私有属性名长度错位让 __destruct 抢在 __wakeup 与异常退出之前](web-php-deserialization-premature-destruct-bypass.md) | verified | high | 2026-11-08 |
| [PHP 反序列化组合绕过：& 引用让 __wakeup 随机 md5 自比较恒真，S 十六进制转义隐藏属性名过关键字检查，__toString→__invoke→__call→__set 链入 sprintf SQL 注入](web-php-deser-wakeup-reference-fake-equality-s-escape-set-sqli-chain.md) | verified | medium | 2026-12-13 |
| [PHP 反序列化绕过 __wakeup 资源置空：三对象析构 + 构造器重入 + 引用调用 execute](web-php-deserialization-wakeup-resource-null-destruct-reentry.md) | verified | high | 2026-11-06 |
| [PHP 反序列化过滤器只匹配小写 s：大写 S 十六进制转义绕过并触发 __toString 读文件](web-php-deserialization-capital-s-hex-escape-regex-filter-bypass.md) | verified | high | 2026-11-06 |
| [PHP 反序列化魔术方法回显反射型 XSS：__destruct/__toString 把攻击者控制的属性直接输出到页面](web-php-deserialization-destruct-echo-reflected-xss.md) | verified | high | 2026-11-14 |
| [PHP 反序列化魔术方法接力：str_split 触发 __toString、var_dump 触发 __debugInfo、未定义属性/方法触发 __get/__call，链尾 file_put_contents 写马再 rename](web-php-deserialization-magic-chain-strsplit-debuginfo-call-file-write.md) | verified | high | 2026-12-13 |
| [PHP 反序列化魔术方法链：__destruct 起步经 __toString/__get/__call 到 eval，并用属性数绕过 __wakeup](web-php-deserialization-magic-chain-eval-wakeup-bypass.md) | verified | high | 2026-11-05 |
| [PHP 反序列化黑名单以 O:/a: 开头：用 ArrayObject 等 C: 格式类包装绕过](web-php-deserialization-c-prefix-arrayobject-bypass.md) | verified | medium | 2026-11-06 |
| [PHP 反序列化：R 引用把 __get 捕获的 flag 别名给 __destruct 输出，S 十六进制转义绕过 admin/关键词 preg_replace](web-php-deserialization-reference-get-destruct-echo-flag.md) | verified | medium | 2026-12-13 |
| [PHP 反序列化：魔术方法内“先覆盖再比较”的条件用序列化引用别名绕过](web-php-deserialization-reference-alias-cover-compare-bypass.md) | verified | high | 2026-12-12 |
| [PHP 多对象析构顺序链：new 匿名类 → 注册全局函数 → 调用 include 读文件或 php://filter RCE](web-php-deserialization-multi-destruct-anonymous-class-global-function-chain.md) | verified | medium | 2026-11-06 |
| [PHP 字符逃逸注入不可控 CtrlCase + POP 链 dbCtrl::login 任意 SQL 读取 admin 凭据](web-php-deserialization-char-escape-pop-dbctrl-sqli.md) | verified | medium | 2026-11-06 |
| [PHP 对象注入借 TCPDF::__destruct→_destroy 删除任意文件：imagekeys 数组 unlink 与 K_PATH_CACHE 前缀穿越](web-php-deserialization-tcpdf-destruct-destroy-imagekeys-unlink-file-delete.md) | verified | medium | 2026-12-13 |
| [PHP 序列化可逆转义缩短逃逸：字面 \0\0\0 读时还原为 NUL*NUL 致声明长度吞并后续字段，动态属性注入任意对象（Joomla 风格）](web-php-deserialization-reversible-null-replace-shortening-object-injection.md) | verified | high | 2026-12-14 |
| [PHP 序列化字符逃逸：str_replace 把 8 字符 amgoinvc 换成 4 字符 flag，导致属性边界错位并伪造 admin123](web-php-deserialization-str-replace-length-shortening-escape.md) | verified | high | 2026-11-06 |
| [PHP 序列化正则类名大小写绕过 + 属性数绕过 __wakeup：小写类名躲过 [BA] 校验后经 __destruct/__call eval](web-php-deserialization-class-case-regex-wakeup-property-bypass.md) | verified | medium | 2026-11-13 |
| [PHP 数据库 session 处理器 UPDATE 未转义反斜杠：escape 翻倍 + SQL 字面量还原致 s:N 长度错位吞字符，用户名注入 ;data| 重复键覆盖 $_SESSION['data']](web-php-deserialization-session-db-update-escape-length-desync-key-overwrite.md) | verified | high | 2026-12-19 |
| [PHP 数组整数键上限：写入 PHP_INT_MAX 后 $arr[]= 追加失败返回 NULL，绕过 if($arr[]=...) 守卫进入 eval](web-php-deserialization-array-int-max-append-return-null-bypass.md) | verified | high | 2026-12-13 |
| [PHP 相册 PicManager phar 反序列化：get_pic 的 file_exists($pic) 接收 phar:// 触发，__destruct fopen/fwrite 用对象属性控制路径与内容写 WebShell](web-php-deserialization-phar-file-exists-destruct-logfile-webshell.md) | verified | medium | 2026-12-19 |
| [PHP8 反序列化 __call 可变类/可变方法 sink：ReflectionFunction::invokeArgs 任意函数调用写 WebShell](web-php-deserialization-call-variable-class-method-reflection-invokeargs.md) | verified | high | 2026-11-07 |
| [phpBB CVE-2018-19274：ACP validate_config_vars 的 switch 落穿使 img_imagick 走 raw 路径，phar:// 触发 Guzzle FileCookieJar 写 WebShell](web-php-deserialization-phpbb-validate-config-switch-fallthrough-phar-guzzle-webshell.md) | verified | high | 2026-11-21 |
| [PHPEMS 自定义 session cookie 已知明文还原 32 字节 key 伪造序列化会话：session::__destruct→pdosql→pepdo.exec 注入改管理员密码](web-php-deserialization-custom-session-cookie-known-plaintext-key-forge-sqli.md) | verified | high | 2026-11-12 |
| [phpggc Doctrine/RCE1：doctrine/doctrine-bundle 的 CacheAdapter→MockFileSessionStorage 任意文件写入 + PhpArrayAdapter include 执行](web-php-deserialization-doctrine-rce1-cacheadapter-filewrite-phparrayadapter-include.md) | verified | high | 2026-11-13 |
| [PhpOffice XMLWriter 的 phar 反序列化任意文件删除：__destruct 对 tempFileName 执行 unlink（非 Windows）](web-php-deserialization-phpoffice-xmlwriter-phar-file-delete.md) | verified | high | 2026-11-11 |
| [PHPOK 组合拳：后台 api_code 无 CSRF 被改成已知值，伪造加密 token 触发 token_lib 反序列化，cache::__destruct 经 php://filter 写 webshell](web-php-deserialization-phpok-api-code-csrf-token-forgery-cache-destruct-webshell.md) | verified | high | 2026-11-22 |
| [piapiapia：preg_replace 把 where 换成 hacker 撑长序列化串，nickname 传数组绕过校验并逃逸改写 photo 读 config.php](web-php-deserialization-piapiapia-regex-lengthening-array-bypass-file-read.md) | verified | high | 2026-11-14 |
| [Piwik < 2.16.0 Dashboard savelayout 的 layout 参数对象注入：依赖 Monolog 时用 PHPGGC monolog/rce1 链（SyslogUdpHandler→BufferHandler assert）执行任意 PHP 代码](web-php-deserialization-piwik-savelayout-layout-object-injection-phpggc-monolog-rce.md) | verified | medium | 2026-12-22 |
| [Roundcube CVE-2025-49113：上传参数污染 Session 自定义序列化，触发 preferences 二次反序列化 RCE](web-php-deser-roundcube-49113-session-injection-gpg-rce.md) | verified | high | 2026-11-05 |
| [session 处理器不一致且无可控会话值：用 upload_progress 把 |序列化对象 写进文件名，php 处理器按 | 切分后反序列化](web-php-deserialization-session-handler-mismatch-upload-progress-inject.md) | verified | medium | 2026-11-14 |
| [Showdoc new_is_writeable 的 file 参数 phar:// 触发反序列化：Guzzle FileCookieJar 析构写 cookie 文件 getshell](web-php-deserialization-showdoc-new-is-writeable-phar-guzzle-filecookiejar-webshell.md) | verified | high | 2026-11-08 |
| [SimplePie memcached 缓存投毒 → PHP 对象注入 → 日志目录写 WebShell](web-php-deserialization-simplepie-memcache-poisoning.md) | verified | high | 2026-11-05 |
| [SoapClient _user_agent CRLF 请求分裂：只能发 POST 的 SoapClient 在流中拆出第二个 GET 请求，绕过仅限 GET 的内网网关](web-php-deserialization-soapclient-useragent-crlf-request-splitting-get.md) | verified | medium | 2026-12-18 |
| [SQL 注入写入序列化 SoapClient 到数据列 → 页面二次 unserialize 触发 __call：user_agent CRLF 伪造 127.0.0.1 登录 POST（带攻击者 PHPSESSID），把 admin 会话写进自己会话](web-php-deserialization-sqli-second-order-unserialize-soapclient-crlf-localhost-login.md) | verified | high | 2026-12-21 |
| [SuiteCRM 存库二次反序列化：任意表插入 inbound_email.stored_options，EmailUIAjax sendEmail 以 fromAccount 取出并 unserialize，经 Guzzle FileCookieJar 析构落盘 WebShell](web-php-deserialization-suitecrm-inbound-email-stored-options-unserialize-filecookiejar.md) | verified | high | 2026-12-14 |
| [Symfony Cache 反序列化 POP 链（任意文件读变体）：TagAwareAdapter::__destruct → invalidateTags → pool->saveDeferred → PhpArrayAdapter::initialize 的 include 可控 file 读取文件](web-php-deserialization-symfony-cache-tagawareadapter-phparrayadapter-include.md) | verified | medium | 2026-12-15 |
| [Symfony Cache 反序列化 POP 链：TagAwareAdapter::__destruct → commit/invalidateTags → pool->saveDeferred → ProxyAdapter::doSave 的 ($this->setInnerItem)($innerItem,$item) 动态调用 → system 执行命令](web-php-deserialization-symfony-cache-tagawareadapter-proxyadapter-dosave-system.md) | verified | high | 2026-12-15 |
| [Symfony String POP 链：UnicodeString::__wakeup 经 normalizer_is_normalized 强制触发 LazyString::__toString，可调用数组动态调用 RCE](web-php-deserialization-symfony-unicodestring-normalizer-lazystring-pop.md) | verified | high | 2026-11-21 |
| [ThinkPHP 3.2.x 内置类 POP 链：Imagick::__destruct → Memcache::destroy → Model::delete → Db\Driver::delete 控制表名/WHERE 与数据库配置](web-php-deserialization-thinkphp32-imagick-memcache-model-db-delete-pop-chain.md) | verified | medium | 2026-11-16 |
| [ThinkPHP 5.0.x 反序列化 File::set 写 Webshell 遇 short_open_tag=On：rot13 死亡绕过失效，改用 convert.iconv.IBM1390%2fUTF-8 把 EBCDIC 编码载荷还原成明文 PHP 落盘](web-php-deserialization-thinkphp50-file-set-short-open-tag-iconv-ebcdic-webshell.md) | verified | medium | 2026-11-22 |
| [ThinkPHP 5.0.x 反序列化 POP 链：Windows→Pivot→Model::toArray append→HasOne/Query→Output::__call→Memcached::write→File::set 写 Webshell（php://filter 绕过 exit）](web-php-deserialization-thinkphp50-windows-pivot-output-file-set-webshell.md) | verified | high | 2026-11-15 |
| [ThinkPHP 5.1 反序列化 POP 链：Windows::__destruct→Pivot/Conversion::__toString→toArray append→Request::__call→isAjax→param→input→filterValue 执行 system](web-php-deserialization-thinkphp51-windows-conversion-request-isajax-filtervalue-rce.md) | verified | high | 2026-11-14 |
| [ThinkPHP 5.1 反序列化任意文件删除：Windows::__destruct→removeFiles 对可控 files 数组逐个 file_exists 后 unlink](web-php-deserialization-thinkphp51-windows-removefiles-arbitrary-file-delete.md) | verified | high | 2026-12-14 |
| [ThinkPHP 5.1.x 反序列化链二：Windows→Pivot 的 __toString 走 toArray→getAttr，withAttr 数组里的函数名被当变量函数执行](web-php-deserialization-thinkphp51-windows-pivot-withattr-closure-rce.md) | verified | high | 2026-11-16 |
| [ThinkPHP 5.2 反序列化链：toArray append→think\Db::__call 用 config['query'] 实例化 think\Url，构造器 include runtimePath/route.php 包含 getshell](web-php-deserialization-thinkphp52-db-call-url-runtimepath-route-include-rce.md) | verified | high | 2026-12-14 |
| [ThinkPHP 6 (≤6.0.12) Model 链：__destruct lazySave→save→updateData→checkAllowFields→db 拼接触发 __toString](web-php-deserialization-thinkphp6-model-destruct-tostring-chain.md) | verified | high | 2026-11-15 |
| [ThinkPHP 6 <=6.0.3 withAttr 回调用 Opis\Closure SerializableClosure 执行任意闭包](web-php-deserialization-thinkphp6-opis-closure-withattr-callback-rce.md) | verified | high | 2026-11-17 |
| [ThinkPHP 6 __toString 后链：Conversion.toArray 走 getAttr→getValue，withAttr 数组里的函数名被当回调执行](web-php-deserialization-thinkphp6-conversion-toarray-withattr-callback-rce.md) | verified | high | 2026-11-08 |
| [ThinkPHP 6 CacheStore → think\cache\driver\File::set：php://filter write=convert.base64-decode 绕过文件头包裹写 WebShell](web-php-deserialization-thinkphp6-cachestore-file-set-filter-base64-webshell.md) | verified | high | 2026-11-16 |
| [ThinkPHP 6.0.0~6.0.13 Model 链：relationWrite→autoRelationUpdate→getRelation→save→setAttr 触发 Url.__toString，经 Channel/Store.serialize 落到 Request::param 的 filter 参数执行 system（CVE-2022-45982）](web-php-deserialization-thinkphp6-model-relationwrite-store-param-filter-system.md) | verified | high | 2026-11-08 |
| [ThinkPHP 6.0.12 getValue 增加 Closure 检查后的绕过：json + jsonAssoc 走 getJsonValue 的 withAttr 回调执行 system](web-php-deserialization-thinkphp6-0612-json-getjsonvalue-withattr-bypass.md) | verified | medium | 2026-11-13 |
| [ThinkPHP 6.0.8 CacheStore 链：把缓存驱动的 serialize 选项设为 system，json_encode 后的 cache 被当 shell 词执行并落马（CVE-2021-36567）](web-php-deserialization-thinkphp6-flysystem-cachestore-serialize-system-rce.md) | verified | high | 2026-11-08 |
| [ThinkPHP 6.0.8 Flysystem Cached Adapter 链：AbstractCache.__destruct→save→Adapter::write 把 cache 数组当文件内容写 WebShell（CVE-2021-36564）](web-php-deserialization-flysystem-adapter-cache-webshell.md) | verified | high | 2026-11-15 |
| [ThinkPHP 6.0.9 反序列化 __toString 后链：Url::build→Validate::__call→is→type[getDomainBind]→Php::display eval，Model 与 CacheStore 两条入口](web-php-deserialization-thinkphp6-url-validate-getdomainbind-display-eval.md) | verified | high | 2026-11-16 |
| [ThinkPHP 8 反序列化链新 sink：ResourceRegister→Pivot→Validate::__call→view\driver\Php::display 模板 eval 任意代码执行（ConstStub 承载代码）](web-php-deserialization-thinkphp8-resourceregister-validate-php-display-conststub-eval.md) | verified | medium | 2026-12-13 |
| [ThinkPHP 8 反序列化链（CVE-2024-44902）：ResourceRegister → DbManager::__call → createConnection 任意类实例化 → Memcached 构造器 username 比较触发 Pivot __toString → getJsonValue withAttr 回调 RCE](web-php-deserialization-thinkphp8-cve-2024-44902-resourceregister-dbmanager-memcached-pivot-rce.md) | verified | high | 2026-12-13 |
| [ThinkPHP 8 反序列化链：ResourceRegister::__destruct → Resource::parseGroupRule → Pivot __toString → Conversion::getJsonValue 的 withAttr 回调 RCE](web-php-deserialization-thinkphp8-resourceregister-pivot-jsonvalue-withattr-rce.md) | verified | high | 2026-11-08 |
| [ThinkPHP 8 反序列化链：ResourceRegister::__destruct → Resource::parseGroupRule → Pivot __toString → Validate::__call → Request::cookie 落到 filterValue call_user_func](web-php-deserialization-thinkphp8-resourceregister-pivot-validate-cookie-filtervalue-rce.md) | verified | high | 2026-11-08 |
| [ThinkPHP ≤6.0.12 Model 链后段：checkAllowFields→db 拼接触发 Url::__toString→Output::__call→writeln→League\Flysystem\File::write→session File::write 写 WebShell（CVE-2022-33107）](web-php-deserialization-thinkphp6-model-destruct-checkallowfields-output-write-webshell.md) | verified | high | 2026-11-08 |
| [ThinkPHP ≤6.0.13 Psr6Cache 链：pool→Channel.__call→record→Socket.save→Container.invoke 把 format_head 可调用数组当模板渲染，Php::display 内 eval 执行（CVE-2022-38352）](web-php-deserialization-thinkphp6-psr6cache-channel-socket-invoke-display-eval.md) | verified | high | 2026-11-08 |
| [ThinkPHP 会话 ID 拼进 memcached 命令造成 CRLF 注入：写入伪造会话让框架反序列化，走 TP5 Windows→Pivot→Request filter 链执行 system](web-php-deserialization-thinkphp-memcached-crlf-session-poison-pivot-system-rce.md) | verified | medium | 2026-11-09 |
| [ThinkPHP5 Redis 缓存 think_serialize: 前缀触发反序列化：SSRF 经 dict 写入恶意缓存值，\x00/冒号受限时用 bitop not 取反两次走私](web-php-deserialization-thinkphp50-redis-think-serialize-cache-injection.md) | verified | medium | 2026-12-13 |
| [Typecho install.php 反序列化：__typecho_config→Db→Feed.__toString→Request.__get→call_user_func](web-php-deser-typecho-install-cookie-feed-request-call-user-func.md) | verified | high | 2026-11-17 |
| [unserialize 入口与固定串做 === 比较：传序列化标量字符串 s:N:"..." 即可严格相等通过校验](web-php-deserialization-unserialize-scalar-string-strict-compare-bypass.md) | verified | high | 2026-12-19 |
| [unserialize 前只查 substr($data,0,2)!=='O:' 与 O:\d:/ 黑名单：a:1:{i:0;O:+8:"类"} 数组包裹 + 长度加号绕过，__destruct 写 webshell](web-php-deserialization-array-wrap-o-plus-blacklist-bypass-webshell.md) | verified | medium | 2026-12-13 |
| [unserialize 后用 == 弱比较判断键值：布尔 true 与任意非空字符串相等绕过校验](web-php-deserialization-weak-compare-bool-true.md) | verified | high | 2026-11-08 |
| [Vanilla Gdn_Configuration → Gdn_ConfigurationSource phar POP 链：format 变量名注入拼出 PHP 语句、tempnam+rename 任意写文件，覆盖 conf/constants.php 绕过 exit 执行代码](web-php-deserialization-vanilla-gdn-configuration-source-pop-arbitrary-config-write.md) | verified | high | 2026-12-20 |
| [Vanilla 论坛 fetchPageInfo 未授权 SSRF：服务端解析攻击者 HTML 的 img src，phar:// 路径直入 getimagesize 触发 phar 反序列化（CVE-2018-18903）](web-php-deserialization-vanilla-fetchpageinfo-ssrf-html-img-phar-getimagesize.md) | verified | high | 2026-12-20 |
| [vBulletin 5.x 前台 RCE：ajax/api/hook/decodeArguments 反序列化 + Iterator rewind 触发 free_result 动态函数调用（CVE-2015-7808）](web-php-deserialization-vbulletin-decodearguments-iterator-free-result-system.md) | verified | high | 2026-12-14 |
| [vim 交换文件 .index.php.swp 泄露源码后的 PHP 反序列化链：首个 GET 参数 $$key 变量变量 + parse_str 二次解析过 var/bbb/ccc 等值检查，unserialize 触发 __destruct call_user_func_array → echo() → system() 命令注入（__wakeup WAF 用 flflagag 双写与 $IFS 绕过）](web-php-deserialization-swp-backup-dollarkey-parse-str-unserialize-wakeup-waf-cmd.md) | verified | high | 2026-12-20 |
| [WebPageTest runtest.php RelayTest 的 rkey 双用途：先写入可控 ini 再作 phar:// 路径前缀触发 is_dir，Monolog POP 链 RCE](web-php-deserialization-webpagetest-rkey-phar-is-dir-monolog-rce.md) | verified | high | 2026-11-15 |
| [WeCenter v3.3.4 前台 phar 反序列化链：Cookie 微信绑定 headimgurl 入库，同步任务 file_get_contents(phar://) 触发 AWS_MODEL::__destruct 任意 SQL，改上传后缀白名单后 RCE](web-php-deserialization-wecenter-headimgurl-phar-awsmodel-sql-upload-rce.md) | verified | high | 2026-12-14 |
| [WordPress 6.4 WP_HTML_Token phar 反序列化 RCE：插件任意上传 + 视频插件 is_readable 触发](web-php-deserialization-wordpress-64-wp-html-token-phar-chain.md) | verified | medium | 2026-11-12 |
| [WordPress < 6.3.2 核心反序列化链：WP_Theme::__toString → WP_Block → Session → Hooks::dispatch 可变函数 RCE](web-php-deserialization-wordpress-core-gadget-chain-wp-theme-hooks-dispatch.md) | verified | medium | 2026-11-11 |
| [WordPress GiveWP give_title 捐赠者头衔未授权对象注入：donor meta 的 maybe_unserialize 与 Stripe/ValidGenerator POP 链执行 shell_exec](web-php-deserialization-wordpress-givewp-give-title-donor-meta-unserialize-pop-rce.md) | verified | high | 2026-12-13 |
| [xyhcms 3.6 cookie 反序列化完整链：site.php 泄露 SysCrypt 密钥 + TP3.2.3 Imagick POP 链 + 恶意 MySQL 读配置/堆叠注入/字段缓存列名写 PHP getshell](web-php-deserialization-xyhcms-cookie-syscrypt-tp32-pop-chain.md) | verified | high | 2026-11-18 |
| [Yii 2.0.42/codeception 依赖反序列化 POP 链：RunProcess::__destruct 入口经 Prophecy/Faker/LazyString/PumpStream 多路 RCE](web-php-deserialization-codeception-runprocess-pop-chains.md) | verified | high | 2026-11-17 |
| [Yii2 <2.0.38 CVE-2020-15148 原始 POP 链：BatchQueryResult::__destruct 经 Faker Generator::__call 转发到 yii\rest\CreateAction::run，call_user_func($checkAccess,$id) 执行任意命令](web-php-deserialization-yii2-cve-2020-15148-batchqueryresult-faker-createaction.md) | verified | high | 2026-11-21 |
| [Yii2 <=2.0.39 POP 链：Context::__destruct 遍历 TestSuite 触发 Generator::__call，formatters 回调到 MockClass::generate 的 eval](web-php-deserialization-yii2-context-testsuite-faker-generator-mockclass-eval.md) | verified | high | 2026-12-10 |
| [Yii2 <=2.0.45 POP 链：Context::__destruct 触发 TestSuite::getIterator → ValidGenerator::__call，DefaultGenerator 回值 + call_user_func(validator) 执行 system](web-php-deserialization-yii2-context-testsuite-faker-validgenerator-system.md) | verified | high | 2026-12-10 |
| [Yii2 CVE-2020-15148 修复绕过：RunProcess::__destruct 入口 + Faker Generator formatters 可变函数调度任意类方法，借 DbTarget::export 参数可控执行命令](web-php-deserialization-yii2-cve-2020-15148-runprocess-faker-formatters-dbtarget.md) | verified | medium | 2026-11-20 |
| [Zend Framework 1 反序列化 POP 链：Zend_Log __destruct 经 Mail 与 Config_Writer_Yaml 调用 CodeGenerator_Php_File::write 写 webshell](web-php-deserialization-zf1-log-yaml-codegenerator-webshell-write.md) | verified | high | 2026-11-18 |
| [Zend Framework 1 反序列化 POP 链：Zend_Log __destruct 经 Mail/Layout/Inflector 到 create_function 代码注入](web-php-deserialization-zf1-loglayout-inflector-createfunction-rce.md) | verified | medium | 2026-11-18 |
| [ZhiCMS CVE-2024-0603 反序列化链：simple_html_dom 析构 clear → MemcachedDriver::clear 触发 __toString → Template::display extract 覆盖后 eval](web-php-deserialization-zhicms-cve-2024-0603-simple-html-dom-template-eval.md) | verified | high | 2026-11-09 |
| [ZipArchive::open OVERWRITE 作为反序列化原生类文件删除 sink：打开后不写入、对象销毁即删除目标文件](web-php-deserialization-ziparchive-overwrite-file-delete.md) | verified | medium | 2026-11-09 |
| [上传 phar 图片经 finfo_file 触发反序列化：__wakeup 反射 newInstanceArgs 实例化 SoapClient，CRLF 头 SSRF 本机 admin.php 后靠 __destruct 回传 flag](web-php-deserialization-phar-wakeup-reflection-soapclient-crlf-ssrf-admin-chain.md) | verified | high | 2026-12-15 |
| [任意文件读 + compress.zlib 远程流落地临时文件 + Windows 末尾". "Trick 构造 phar:// 反序列化](web-php-deserialization-zlib-temp-file-windows-trailing-dot-phar.md) | verified | medium | 2026-11-21 |
| [修改 Phar 序列化元数据后重算 SHA1 签名：属性数绕 __wakeup 再 gzip 上传过正则](web-php-deserialization-phar-edit-metadata-resign-sha1.md) | verified | high | 2026-11-09 |
| [入口类 __destruct 经 call_user_func_array 分发可控 method/args 调 login()：func_get_args 拼 SQL 的注入点用 union 把含文件包含对象的序列化串写进查询结果，二次 unserialize 后 __destruct include；O:+5 同时绕过 __wakeup 与 O:\d: 校验](web-php-deserialization-destruct-call-user-func-sqli-union-second-unserialize-include.md) | verified | high | 2026-12-20 |
| [六跳 POP 链：__destruct 赋值触发 __set，echo 触发 __toString，读未定义属性触发 __get，isset 触发 __isset，调未定义方法触发 __call，最终进 __invoke 里 eval](web-php-deserialization-destruct-set-tostring-get-isset-call-invoke-eval.md) | verified | medium | 2026-11-09 |
| [反序列化反射三段调用 gadget：ReflectionClass::newInstanceArgs + ReflectionMethod::invoke×3 构造 mysqli init/real_connect/query，接 Rogue MySQL 的 LOAD DATA LOCAL INFILE 触发二次 phar 反序列化](web-php-deserialization-reflection-three-slot-mysqli-rogue-mysql-phar.md) | verified | medium | 2026-12-15 |
| [反序列化类型混淆：__destruct 用 === 重置、process 用 == 分支，整数 2 同时躲过重置并进入 read](web-php-deserialization-areserialz-int-string-strict-loose-bypass.md) | verified | high | 2026-11-14 |
| [四层魔术方法接力 POP：__call 里 echo 属性触发 __toString，__toString 写属性触发 __set，__set 读属性触发 __get，最终 $$key 变量变量 + file_get_contents 任意文件读取](web-php-deserialization-call-tostring-set-get-variable-variable-file-read.md) | draft | high | 2026-11-08 |
| [四类魔术方法串成 POP 链：__destruct→__toString→__get→__invoke 落到 call_user_func($_GET)](web-php-deserialization-destruct-tostring-get-invoke-call-user-func.md) | draft | high | 2026-11-09 |
| [存储型/二次 phar 触发：可控 URL 先经业务入库，后台同步任务出库后传入 file_get_contents 完成反序列化](web-php-deserialization-stored-db-url-sync-task-phar-trigger.md) | verified | medium | 2026-12-14 |
| [狂雨小说CMS 前台 Cookie lf_read_log 反序列化 RCE（CNVD-2021-16864）：/user/recentread 读取即 unserialize，套 ThinkPHP 5.1.33 withAttr 链](web-php-deserialization-kyxscms-cookie-read-log-unserialize-thinkphp51-rce.md) | verified | high | 2026-11-17 |
| [签名 Cookie 文件管理器：str_replace('../','./') 变短逃逸跨对象注入 ZipArchive，借应用 open() 多态调用以 flags=9 删 .htaccess 后上传 webshell](web-php-deserialization-signed-cookie-str-replace-escape-ziparchive-htaccess-webshell.md) | verified | high | 2026-11-22 |
| [简单 POP 链：ping::__destruct 调 cup::cp eval 执行 system('cat /flag')](web-php-deserialization-destruct-cup-eval-pop.md) | verified | medium | 2026-11-08 |
| [迅睿CMS 前台二维码接口 getimagesize 触发 PHAR 反序列化：CodeIgniter4 校验链 system 执行](web-php-deserialization-xunruicms-qrcode-getimagesize-phar-ci4-system.md) | verified | high | 2026-11-08 |
| [迅睿CMS 后台附件设置 is_dir 触发 PHAR 反序列化：CodeIgniter4 RedisHandler→MemcachedHandler→FileHandler POP 链任意文件删除](web-php-deserialization-xunruicms-attach-path-is-dir-phar-ci4-file-delete.md) | verified | high | 2026-12-13 |
| [通达OA <12.4 前台反序列化 RCE：硬编码 cookieValidationKey 伪造 Yii2 CSRF Cookie，经 BatchQueryResult→DataReader→redis Connection→CreateAction 链执行 assert](web-php-deserialization-tongda-oa-yii2-csrf-cookie-batchqueryresult-rce.md) | verified | high | 2026-11-13 |
| [齐博CMS 前台 phar 反序列化：会员头像上传 GIF 伪装 phar，Image/headers 的 url=phar:// 触发 ThinkPHP 5.0 POP 链写 WebShell](web-php-deserialization-qibo-cms-image-headers-phar-avatar-thinkphp50-webshell.md) | verified | medium | 2026-11-16 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
