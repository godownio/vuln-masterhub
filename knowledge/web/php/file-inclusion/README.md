# PHP 文件包含

## 这层是什么

LFI/RFI、伪协议、日志包含与临时文件。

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
| [.htaccess auto_append_file 自包含执行注释内 PHP 并容忍尾随脏字符](web-php-file-inclusion-htaccess-self-include-dirty-bypass.md) | verified | high | 2026-11-05 |
| [.htaccess auto_prepend_file + php://filter base64-decode：把 base64 图片当 PHP 预包含执行](web-php-file-inclusion-htaccess-auto-prepend-base64-filter.md) | verified | high | 2026-11-06 |
| [.htaccess If 表达式盲读：ErrorDocument 404 作为 file('/flag') 前缀匹配 oracle 逐字符爆破](web-php-file-inclusion-htaccess-if-errordocument-blind-read.md) | verified | high | 2026-11-06 |
| [.user.ini auto_prepend_file 包含上传文件实现 PHP-FPM RCE](web-php-file-inclusion-user-ini-auto-prepend-rce.md) | verified | high | 2026-11-05 |
| [.user.ini 改写 session.save_path 把可控 Session 文件写入 Web 目录](web-php-file-inclusion-user-ini-session-save-path-webshell.md) | verified | medium | 2026-11-05 |
| [.user.ini 时区配置报错写 shell：date.timezone 注入 error_log](web-php-file-inclusion-user-ini-timezone-error-log-webshell.md) | verified | high | 2026-11-06 |
| [__autoload 直接 include 类名：class_exists($_GET['c']) 触发加载，c=../../../../etc/passwd 变成任意文件包含](web-php-file-inclusion-autoload-classname-traversal-include.md) | verified | high | 2026-12-13 |
| [allowed_classes 白名单下 unserialize 仍返回可控类名字符串：$var::method() 动态静态调用触发 spl_autoload，自定义加载器目录取自 $_GET 参数 → include 上传 shell](web-php-file-inclusion-autoload-string-classname-dynamic-static-call-dir-include.md) | verified | high | 2026-12-19 |
| [Apache error.log 投毒包含：把 PHP 代码放进失败包含的参数/请求路径写入 error_log，再 include error.log getshell](web-php-file-inclusion-apache-error-log-request-path-poisoning.md) | verified | high | 2026-12-15 |
| [Apache mod_log_rotate 轮转日志文件名预测 + LFI 日志包含：access.log.<当日08:00时间戳> 请求行投毒 getshell](web-php-file-inclusion-apache-mod-log-rotate-timestamp-log-poisoning.md) | verified | high | 2026-11-08 |
| [base64 路径参数任意文件读取：share.php?<base64> 解码为文件路径，.php 后缀黑名单用 %70 URL 编码绕过（检查与 urldecode 顺序不一致）](web-php-file-inclusion-base64-path-param-urlencode-suffix-bypass.md) | verified | medium | 2026-12-15 |
| [beescms 后台 admin_channel.php save_backup：file_name 穿越 + 自动补 .php，include 包含任意 PHP 文件（配合上传 getshell）](web-php-file-inclusion-beescms-admin-channel-save-backup-filename-traversal.md) | verified | high | 2026-11-15 |
| [beescms 后台 admin_template.php?action=xg 模板 file 参数穿越：CMS_PATH 拼接后 fopen/fread 读取任意文件（含数据库配置）](web-php-file-inclusion-beescms-admin-template-file-traversal-read.md) | verified | high | 2026-11-15 |
| [BlueCMS user.php?act=pay 的 pay 参数拼进 include：../ 穿越 + 路径长度截断绕过 .php 后缀，配合头像上传 jpg 内嵌 PHP 拿 shell](web-php-file-inclusion-bluecms-pay-param-path-truncation-avatar-rce.md) | verified | high | 2026-11-15 |
| [call_user_func 可控时用 session_start(options) 覆盖 save_path：把可控 Session 文件写进 open_basedir 允许的 Web 目录再包含](web-php-file-inclusion-bestphp-session-start-options-save-path.md) | verified | high | 2026-11-21 |
| [call_user_func($func, $_GET) 回调名可控：function=extract 让 extract($_GET) 覆盖 $file 变量，include($file) 变任意文件包含（php://filter 读源码），默认 filters 关键词黑名单形同虚设](web-php-file-inclusion-call-user-func-extract-get-file-overwrite.md) | verified | high | 2026-12-20 |
| [CmsEasy 后台语言编辑 edit_action：GET lang_choice 拼入 include 路径，包含上传的图片马实现 RCE](web-php-file-inclusion-cmseasy-language-edit-lang-choice-upload-image-rce.md) | verified | high | 2026-12-14 |
| [CodeIgniter Loader::model() 用户可控模型名目录穿越：../ 拼入 require_once 路径，加载即 new 实例化执行攻击者类构造函数](web-php-file-inclusion-codeigniter-loader-model-traversal-instantiate.md) | verified | medium | 2026-11-17 |
| [Concrete CMS ≤8.5.5（CVE-2021-40097）：后台块排版 bFilename 路径穿越，渲染时 include 上传文件 RCE](web-php-file-inclusion-concrete-cms-cve-2021-40097-bfilename-template-traversal.md) | verified | high | 2026-11-15 |
| [error_log 写马被 html_errors 挡时的 UTF-7 绕过：报错把 +ADw?php 形式载荷写入日志，include_path 指向该目录并以 zend.multibyte + zend.script_encoding=UTF-7 包含解码执行](web-php-file-inclusion-error-log-utf7-include-execute.md) | verified | medium | 2026-12-14 |
| [EyouCMS 后台插件安装 downloadInstall：从 eyoucms.com 域下载 zip 解压后 include 包内 config.php，借官方站点上传承载恶意包 getshell](web-php-file-inclusion-eyoucms-weapp-downloadinstall-include-config.md) | verified | medium | 2026-12-12 |
| [Fastadmin lang 参数路径穿越读 database 配置：连库查 fa_admin_log 找后台入口并替换管理员密文登录](web-php-file-inclusion-fastadmin-lang-traversal-database-admin-takeover.md) | verified | high | 2026-11-07 |
| [file:// 伪协议包含读取本地文件：allow_url_fopen/allow_url_include 双 off 仍可用的 LFI 读取原语](web-php-file-inclusion-file-wrapper-local-read.md) | verified | medium | 2026-11-14 |
| [H3C 网管系统 .mds 路由 sys_corefile_sysinfo_download：file_name 直拼 /mnt/ 前缀、../ 穿越 file_get_contents 任意文件读取](web-php-file-inclusion-h3c-mds-syscorefile-filename-traversal-read.md) | verified | high | 2026-11-11 |
| [iconv UTF-7//IGNORE 脏字节夹在关键词中绕过 WAF 后读取任意文件](web-php-file-inclusion-iconv-ignore-dirty-byte-waf-bypass.md) | verified | high | 2026-11-05 |
| [include($path) 黑名单漏掉 php://filter：用 filter chain 在包含点执行 echo base64|base64 -d > shell.php 落 webshell](web-php-file-inclusion-filter-chain-exec-write-webshell.md) | verified | medium | 2026-11-09 |
| [Info 类开源 CMS 后台路由参数控制任意模块类加载：loadtemp doviewHtml 的模板路径进 compile/include 导致 getshell（配合 uploadify 白名单上传）](metinfo-admin-route-loadtemp-dofetch-compile-include-rce.md) | verified | medium | 2026-12-09 |
| [ISO-2022-CN-EXT 状态机吞字节绕过路径黑名单：iconv //IGNORE 归一化还原 ../ 路径](web-php-file-inclusion-iso2022cn-ext-state-machine-blacklist-bypass.md) | verified | medium | 2026-11-06 |
| [JSON 请求体 Unicode 转义绕过原始文本关键词过滤：json_decode 还原 flag/php 关键字，php://filter base64 再绕过内容审查](web-php-file-inclusion-json-unicode-escape-php-filter-base64-censor-bypass.md) | verified | high | 2026-12-14 |
| [JSON 预览服务两阶段文件读取：前缀校验路径穿越读源码 + .tmp 内容二次解析 php://filter 绕过 scheme 黑名单](web-php-file-inclusion-json-preview-tmp-uri-php-filter-scheme-bypass.md) | verified | high | 2026-11-06 |
| [KindEditor file_manager_json.php 目录遍历：attached 目录缺失时 realpath 为空导致从 / 浏览全盘，绕过 ../ 过滤](web-php-file-inclusion-kindeditor-file-manager-json-root-traversal.md) | verified | high | 2026-11-17 |
| [LFI page 参数 + php://input：POST 体被当作 PHP 代码执行并落盘 upload 可写目录 getshell](web-php-file-inclusion-input-wrapper-post-code-webshell.md) | verified | high | 2026-11-20 |
| [LFI 关键字黑名单绕过：data:// 加 base64 编码 PHP 载荷，include 参数不含可疑子串仍被解码执行](web-php-file-inclusion-data-base64-keyword-waf-bypass.md) | verified | high | 2026-12-13 |
| [LFI 包含 /var/log/auth.log：把 PHP 代码作为 SSH 登录用户名发过去，sshd 在 Invalid user 日志中落盘后 include 执行 getshell](web-php-file-inclusion-auth-log-ssh-username-poisoning-rce.md) | verified | high | 2026-12-20 |
| [LFI 包含 pearcmd.php：register_argc_argv 查询串注入 config-create 写 Webshell](web-php-file-inclusion-pearcmd-argv-config-create-webshell.md) | verified | high | 2026-11-05 |
| [LFI 包含 Web 访问日志 getshell：把 PHP 代码写进 User-Agent 或请求行](web-php-file-inclusion-access-log-poisoning-webshell.md) | verified | high | 2026-11-05 |
| [LFI 包含上传到非 Web 目录的临时文件拿 RCE：base64 路径参数路径遍历 + 任意文件上传组合拳](web-php-file-inclusion-base64-path-param-traversal-upload-temp-include-rce.md) | verified | high | 2026-12-14 |
| [LFI 包含邮件日志 getshell：telnet SMTP 25 在 RCPT TO 写入 <?php system($_GET["c"]); ?>，Postfix 把非法收件地址记入 /var/log/mail.log，再 include 该日志执行（MSF web_delivery 拿会话）](web-php-file-inclusion-smtp-mail-log-poisoning-rcpt-to-webshell.md) | verified | high | 2026-12-18 |
| [LFI 参数直读任意文件 + 备份文本多层 base64 循环解码：还原 SSH 明文口令并口令复用登录主机](web-php-file-inclusion-lfi-backup-multilayer-base64-ssh-credential.md) | verified | high | 2026-12-16 |
| [LFI 绝对路径包含 MySQL general_log 投毒：phpMyAdmin root/root 开启 general_log 后执行含 PHP 代码的 SQL，再 include.php?filename=c:\phpStudy\MySQL\data\<host>.log 让日志里的代码执行](web-php-file-inclusion-mysql-general-log-default-path-lfi-phpmyadmin-weak-password.md) | verified | medium | 2026-12-20 |
| [LFI 黑名单扫原始串、`php://filter` 包含时再解码一次：只把关键字里一个字符写成 `%25XX` 即可穿过长篇黑名单](web-php-file-inclusion-filter-name-partial-urlencode-bypass.md) | verified | medium | 2026-11-09 |
| [LightCMS 后台 NEditor 链：catchimage 任意文件读取 + testInclude 包含上传图片一句话 RCE](web-php-file-inclusion-lightcms-neditor-catchimage-testinclude-rce.md) | verified | high | 2026-11-17 |
| [MaxSite CMS require-maxsite 路由：Base64 路径包含泄露更新密钥与源码](web-php-maxsite-require-route-base64-include-key-leak.md) | verified | medium | 2026-11-06 |
| [mPDF 旧版 annotation 标签 LFI：可控 PDF 模板里嵌 <annotation file="/etc/passwd" .../> 把服务器本地文件塞进生成的 PDF 供下载读取](web-php-file-inclusion-mpdf-annotation-tag-embed-local-file.md) | verified | high | 2026-12-18 |
| [MyBB 后台把头像上传路径改到语言目录：上传小图片马后经语言文件编辑 @include 执行](web-php-file-inclusion-mybb-avatar-uploadpath-language-include-rce.md) | verified | high | 2026-12-14 |
| [MySQL .frm 表结构文件作为 LFI 载荷载体：把一句话写进列名，include datadir/db/table.frm 执行 PHP](web-php-file-inclusion-mysql-frm-datafile-include-payload.md) | verified | high | 2026-11-14 |
| [Nginx 大请求体临时文件经 /proc/<pid>/fd 访问：PHP putenv LD_PRELOAD 加载请求体 .so 实现 LFI 到 RCE](web-php-file-inclusion-nginx-body-tempfd-proc-fd-ld-preload-rce.md) | verified | high | 2026-11-15 |
| [OurPHPCMS 数据库备份写 PHP + 恢复入口路径穿越包含：fsqltable 表名注入写 eval 马，借 VERSION 常量绕过守卫 getshell](web-php-file-inclusion-ourphpcms-backup-write-version-bypass.md) | verified | high | 2026-11-14 |
| [PbootCMS 2.07 前台 Tag 控制器 tagstpl 路径穿越：parser 单次替换 ../ 可双写还原，模板编译后 include 任意文件读取/包含](web-php-file-inclusion-pbootcms-tag-tagstpl-parser-doublewrite.md) | verified | high | 2026-12-13 |
| [PbootCMS ≤3.0.2 前台 pboot:if 表达式 require 包含上传头像图片/日志 getshell（require 未进黑名单 + decode_string 还原引号）](web-php-rce-pbootcms-require-avatar-upload-log-inclusion.md) | verified | medium | 2026-11-18 |
| [PHP (int) 强转只取数字前缀：file_exists('./pws/'.(int)$id.'.pw') 被数字 id 满足，原串 id=数字/../.. 再进 file_get_contents 路径穿越](web-php-file-inclusion-int-cast-numeric-prefix-file-get-contents-traversal.md) | verified | high | 2026-12-18 |
| [PHP 7.2+ __autoload 前类名 strspn 过滤：带 / 的穿越类名不再触发 autoload，改用内置类 SimpleXMLElement 做 blind XXE](web-php-file-inclusion-php72-autoload-classname-filter-builtin-simplexml-xxe.md) | verified | high | 2026-12-18 |
| [PHP <5.3.4 空字节截断文件包含：go=/data/userpic/2.jpg%00 截掉代码追加的 .php，包含头像 JPG 图片马执行并 fputs 写 shell](web-php-file-inclusion-null-byte-truncation-image-shell.md) | verified | high | 2026-11-18 |
| [PHP data:// 伪协议包含 + 短标签：allow_url_include 开启时 LFI 直接执行内联 PHP](web-php-file-inclusion-data-wrapper-short-tag-rce.md) | verified | medium | 2026-11-06 |
| [PHP filter chain + CP037 编码绕过：convert.iconv.ASCII.CP037 隐藏 base64/flag 关键字，双重 URL 编码过黑名单](web-php-file-inclusion-filter-chain-cp037-double-urlencode.md) | verified | high | 2026-11-06 |
| [PHP Filter Chain 从空流生成任意字节实现无文件包含 RCE](web-php-file-inclusion-filter-chain-fileless-rce.md) | verified | high | 2026-11-05 |
| [PHP filter chain 错误/大小预言机读任意文件：iconv 链逐字节试探内容](web-php-file-inclusion-filter-chain-oracle-file-read.md) | verified | high | 2026-12-12 |
| [PHP include 白名单校验与执行变量不一致：FileGuard 只校验](web-php-file-inclusion-fileguard-check-use-mismatch-hash-truncation.md) | verified | medium | 2026-11-06 |
| [PHP LFI 读取 /dev/fd 已打开文件描述符绕过路径长度限制](web-php-file-inclusion-proc-self-fd-open-handle-read.md) | verified | high | 2026-11-06 |
| [PHP Session 文件包含：应用把 POST 参数写入 $_SESSION 后 LFI 包含 sess_<PHPSESSID> 执行代码](web-php-file-inclusion-session-poisoning-sess-file.md) | verified | medium | 2026-11-07 |
| [PHP 上传临时文件包含：include($_FILES['file']['tmp_name']) 直接包含即 RCE；仅 LFI 时猜 /tmp/phpXXXXXX 或 PHPsession 文件](web-php-file-inclusion-upload-tmp-name-direct-include-rce.md) | verified | medium | 2026-12-22 |
| [PHP 上传即 include 再 unlink：POST file 数组非连续键让 end() 与 [count()-1] 错位过扩展名校验，$ext 塞 ../ 抵消 rand(100,999). 前缀把文件写到 /tmp 固定路径，hehe 指向 /tmp 文件（不含 $new_name）满足 strpos 校验并在 unlink 前执行](web-php-file-inclusion-array-end-count-bypass-ext-dotdot-rand-prefix-tmp-include.md) | verified | medium | 2026-12-20 |
| [PHP 文件包含 `../` 被单次替换 → `....//` 双写绕过读源码，再逐层把 eval 改 echo 脱混淆取一句话木马密码拿 RCE](web-php-file-inclusion-doublewrite-lfi-eval-chain-webshell.md) | verified | medium | 2026-11-08 |
| [PHP 文件读取参数编码与过滤顺序利用：双重 base64 + hex2bin 解码文件名，preg_replace 白名单后 str_replace('config','!') 构造被过滤字符读隐藏文件，结果以 data URI 回显](web-php-file-read-double-base64-hex-allowlist-replace-construct-bang.md) | verified | high | 2026-12-16 |
| [PHP 框架视图渲染 extract($vars) 变量覆盖：JSON 参数覆盖 $__template_path__ 转任意包含，借 include 报错污染框架日志 getshell](web-php-file-inclusion-framework-view-extract-template-path-override.md) | verified | high | 2026-12-13 |
| [PHP 检查-包含 TOCTOU：file_get_contents 查 '<?' 后 include 同一用户可控流，compress.zlib 临时文件 + 输出缓冲泄露沙箱路径竞争执行](web-php-file-inclusion-check-then-include-toctou-zlib-temp-race.md) | verified | medium | 2026-12-14 |
| [PHP 源码加密扩展的编译 hook 用 strstr 判断文件名是否含 :// 来跳过解密：给文件名加未注册 scheme 前缀（aa://../../..）即走原版编译，直接执行本地文件](web-php-file-inclusion-encrypted-source-hook-scheme-strstr-skip-decrypt.md) | verified | medium | 2026-12-21 |
| [PHP 编辑器 file_get_contents("uploads/$file")：../ 穿越读取任意文件](web-php-file-inclusion-editor-file-get-contents-uploads-prefix-traversal.md) | verified | high | 2026-11-08 |
| [PHP 语言包 require_once('/lang/'.$lang) 仅 str_replace('../','') 单趟过滤：Accept-Language 头传 ....// 或 ..././ 经替换还原 ../ 实现任意文件包含](web-php-file-inclusion-accept-language-str-replace-dotdot-require-once.md) | verified | medium | 2026-12-20 |
| [PHP 错误日志投毒将恶意代码写入 Web 目录实现 RCE](web-php-file-inclusion-php-error-log-poisoning-webshell.md) | verified | high | 2026-11-05 |
| [php://filter chain 写文件：file_put_contents(file_get_contents) 把生成内容落到 eval.php](web-php-file-inclusion-filter-chain-file-write-webshell.md) | verified | high | 2026-11-06 |
| [php://filter convert.quoted-printable-encode 崩溃驻留上传临时文件：爆破 /tmp/phpXXXXXX 后 LFI 包含 getshell](web-php-file-inclusion-quoted-printable-crash-tmp-upload-persist-lfi.md) | verified | medium | 2026-11-15 |
| [php://filter 只校验 resource 值不校验完整 wrapper：resource=index.php 通过检查后包含整个 filter URL 读源码](web-php-file-inclusion-php-filter-resource-check-bypass.md) | verified | high | 2026-11-07 |
| [php://filter 在 filter 与 resource 之间插入编码过滤器，绕过 ter/res 关键字黑名单读源码](web-php-file-inclusion-php-filter-insert-bypass.md) | verified | high | 2026-11-05 |
| [php://filter 桶队尺寸控制：zlib.inflate 生成多桶 + dechunk 每桶前置尺寸与零填充，使 0x100 等指定大小的 bucket 按需出现](web-php-file-inclusion-php-filter-bucket-brigade-dechunk-sizing.md) | verified | medium | 2026-11-09 |
| [php://filter/convert.base64-encode 任意文件读取：include/file_get_contents 参数可控时的基础读源码原语](web-php-file-inclusion-php-filter-base64-source-read.md) | verified | high | 2026-11-14 |
| [php://filter/resource= 后接用户输入时用 <过滤器>/../<文件> 路径穿越注入过滤器：base64 落盘再包含解码执行 RCE](web-php-file-inclusion-php-filter-resource-inject-traversal.md) | verified | high | 2026-11-16 |
| [php://filter/string.strip_tags 段错误让上传临时文件驻留 /tmp：无 phpinfo 时靠列目录取 phpXXXXXX 文件名再 LFI 包含](web-php-file-inclusion-strip-tags-segfault-tmp-upload-dirlist.md) | verified | medium | 2026-12-15 |
| [PHP_SESSION_UPLOAD_PROGRESS + LFI 条件竞争：把 payload 写进 session 文件并包含 getshell](web-php-file-inclusion-session-upload-progress-lfi-shell.md) | verified | high | 2026-11-08 |
| [PHPCMS v9.6.1 前台任意文件读取：down.php 的 a_k sys_auth 链路 + 后缀正则被 <> 替换绕过（ph>p），9.6.2 Windows %81 仍可绕](web-php-file-inclusion-phpcms961-down-ak-arbitrary-file-read-bypass.md) | verified | medium | 2026-12-15 |
| [PHPMailer ≤6.4.1 setLanguage lang_path UNC 包含：Windows 加载远程共享 PHP 文件执行（CVE-2021-34551）](web-php-file-inclusion-phpmailer-cve-2021-34551-setlanguage-unc.md) | verified | high | 2026-11-17 |
| [phpMyAdmin 4.8.0–4.8.1 target 参数 LFI（CVE-2018-12613）：checkPageValidity 校验解码值、include 用原值，%253f 双编码绕过白名单](web-php-file-inclusion-phpmyadmin-cve-2018-12613-target-lfi-rce.md) | verified | high | 2026-11-14 |
| [phpMyAdmin 4.8.3 转换配置 input_transformation 经 pma__column_info 注入 tbl_replace.php include_once 的本地文件包含](web-php-file-inclusion-phpmyadmin-column-info-input-transformation-include-lfi.md) | verified | high | 2026-12-15 |
| [require_once/include_once 去重绕过：堆叠 /proc/self/root 软链接使 realpath 解析失败，同一文件被再次包含并借 php://filter 读源码](web-php-file-inclusion-require-once-realpath-symlink-depth-bypass.md) | verified | medium | 2026-12-13 |
| [RewriteRule 前缀绕过 + 插件标记行：恢复被禁用的上传并包含 PHP](web-php-file-inclusion-addon-manager-rewrite-marker-bypass.md) | verified | high | 2026-11-05 |
| [robots.txt 绝对路径 + img.php LFI 读后台凭据，页面注释泄露 cmd 参数 RCE](web-php-file-inclusion-robots-absolute-path-credentials-comment-rce.md) | verified | high | 2026-11-08 |
| [Session 文件包含的 Cookie 跳板：黑名单只过滤 GET/POST 不过滤 Cookie —— 用户名 `<?=include"$_COOKIE[a]`（≤22 字符）经送宠物日志落入 sess 文件，Cookie a=php://filter/convert.base64-decode/resource=upload/<md5(salt+email)>/command.txt，character 页把 base64 版 `<?=`$_GET[f]`;` 截断写入 command.txt，包含 sess 文件两跳后 RCE](web-php-file-inclusion-session-file-cookie-jump-phpfilter-base64-decode.md) | verified | high | 2026-12-21 |
| [ShirneCMS UEditor action=proxy source 伪协议任意文件读取（CVE-2022-37299）→ config/database.php 凭据 → phpMyAdmin/后台 → 模板写入与包含 getshell](web-php-file-inclusion-shirnecms-cve-2022-37299-ueditor-file-read-to-admin-shell.md) | verified | medium | 2026-11-13 |
| [ThinkCMF 前台 a=display 任意模板文件包含：templateFile 经 parseTemplate 的 is_file 直通模板编译，可渲染任意文件或配合上传执行代码](web-php-file-inclusion-thinkcmf-display-templatefile-arbitrary-content-include.md) | verified | high | 2026-12-14 |
| [ThinkPHP 3.2.3 _empty 把 URL 方法名原样传给 display：a 参数填 Runtime 日志绝对路径，包含日志执行 PHP](web-php-file-inclusion-thinkphp32-empty-display-runtime-log-include.md) | verified | high | 2026-11-17 |
| [ThinkPHP 5 日志路径被改为 LOG_PATH/BIND_MODULE 时：__include_file 包含投毒日志，并用 show_source 读配置定位真实日志路径 getshell](web-php-file-inclusion-thinkphp5-custom-log-path-bind-module-log-include.md) | verified | high | 2026-11-18 |
| [ThinkPHP 5.0.x view() 模板路径可控导致文件包含 RCE](web-php-file-inclusion-thinkphp-view-template.md) | verified | high | 2026-11-04 |
| [ThinkPHP 5.1 开启 lang_switch_on 后 LoadLangPack→Lang::detect→Lang::load include：lang 参数目录穿越包含任意 PHP，配 pearcmd 写 /tmp 达成 RCE（QVD-2022-46174）](web-php-file-inclusion-thinkphp5-lang-switch-on-loadlangpack-traversal-include.md) | verified | high | 2026-11-15 |
| [ThinkPHP 5.1 模块名 Windows 反斜杠路径穿越：s 参数经 Module::init 与 App::init 让 config 加载器 include 任意目录 .php](web-php-file-inclusion-thinkphp51-module-backslash-config-include.md) | verified | high | 2026-12-13 |
| [ThinkPHP __include_file 包含后台上传的 txt：把允许扩展名加进上传白名单，txt 内 PHP 代码被包含后写出 shell.php](web-php-file-inclusion-thinkphp-include-file-upload-txt-include-write-shell.md) | verified | high | 2026-11-17 |
| [ThinkPHP ≤6.0.13 开启多语言后 LoadLangPack 用 get/header/cookie 的 lang 参数拼路径并 include：目录穿越包含任意文件，配 pearcmd 达成 RCE（CVE-2022-47945）](web-php-file-inclusion-thinkphp6-loadlangpack-detect-var-traversal-include.md) | verified | high | 2026-11-08 |
| [TPshop 供应商后台 delivery_print 的 template 参数直入 ThinkPHP fetch()：模板名可控导致本地文件包含，配合头像上传图片马 RCE](web-php-file-inclusion-tpshop-supplier-delivery-print-template-fetch-lfi-rce.md) | verified | high | 2026-12-14 |
| [TPshop 前台 Uploadify::fileList 目录遍历：path 参数拼入 UPLOAD_PATH 后 getfiles 递归列举，type 非 Images/Flash 走 default allowFiles='.+' 列出任意目录文件](web-php-file-inclusion-tpshop-uploadify-filelist-path-traversal.md) | verified | high | 2026-12-16 |
| [URL 域名安全校验对本地路径失效：url=D:/1.txt 直入 file_get_contents 任意文件读取](web-php-file-inclusion-url-domain-check-local-path-bypass.md) | verified | high | 2026-11-08 |
| [WeiPHP 3.0 前台 RCE：UEditor scrawlUp 涂鸦上传图片马 + Forum 控制器 temp 模板包含](web-php-file-inclusion-weiphp3-ueditor-scrawlup-template-include.md) | verified | medium | 2026-11-12 |
| [WeiPHP 5.0 前台 RCE：common_add/common_lists 的 templateFile 经 ThinkPHP 参数绑定自动注入 fetch，包含日志执行](web-php-file-inclusion-weiphp5-templatefile-param-binding-fetch-log.md) | verified | medium | 2026-11-12 |
| [Windows 下 allow_url_include=off 的 RFI：UNC 路径 //host/share/1.php 经 SMB 或 WebDAV 远程加载 PHP](web-php-file-inclusion-unc-smb-webdav-rfi.md) | verified | high | 2026-12-15 |
| [WordPress Advanced Video 1.0 插件 ave_publishPost 的 thumb 路径穿越：wp-config.php 被附件缩略图流程复制到 uploads 后公开下载](web-php-file-inclusion-wordpress-advanced-video-thumb-lfi-wpconfig.md) | verified | high | 2026-11-13 |
| [WordPress Brandfolder 插件 <=3.0 callback.php 未认证 LFI/RFI：wp_abspath 参数直接拼接 require_once 实现任意文件包含](web-php-file-inclusion-wordpress-brandfolder-wp-abspath-unauth-rce.md) | verified | high | 2026-11-12 |
| [WordPress get_page_template 页面模板路径遍历未授权 LFI（CVE-2026-87902）](web-php-file-inclusion-wordpress-page-template-path-traversal.md) | verified | high | 2026-11-05 |
| [WordPress LatePoint <5.1.94 layout 参数本地文件包含（CVE-2025-6715）：set_layout 无条件信任请求参数，render 拼接 include](web-php-file-inclusion-latepoint-layout-cve-2025-6715.md) | verified | high | 2026-11-07 |
| [WordPress mail-masta 1.0 的 count_of_send.php/csvexport.php pl 参数直接 include($_GET['pl'])：本地文件包含读配置与任意文件（CVE-2016-10956）](web-php-file-inclusion-mail-masta-cve-2016-10956-lfi.md) | verified | high | 2026-11-08 |
| [WordPress 图像裁剪路径穿越（CVE-2019-8943）：受控 _wp_attached_file 进入 wp_crop_image，save 不滤 ../ 把含 PHP 代码的图片写入任意目录，配合受限 LFI 达成 RCE](web-php-wordpress-wp-crop-image-meta-path-traversal-lfi-rce.md) | verified | medium | 2026-12-14 |
| [WP Umbrella 插件 handleClonerRequest 未授权文件包含（CVE-2024-12209）：umbrella-backup 查询变量 + filename 参数拼进 include_once，读文件/包含图片马 getshell](web-php-file-inclusion-wp-umbrella-filename-unauth-rce.md) | verified | medium | 2026-12-10 |
| [xhcms 单入口 include('files/'.$r.'.php') 路径穿越：addslashes 不拦点斜杠，可包含任意目录 PHP 文件](web-php-file-inclusion-xhcms-single-entry-r-param-traversal.md) | verified | medium | 2026-11-15 |
| [Yii 框架 View::renderPhpFile 用 extract($_params_, EXTR_OVERWRITE) 覆盖 `$_file_`：render() 的 params 可控时 `_file_=/etc/passwd` 触发 require 任意本地文件包含](web-php-file-inclusion-yii-renderphpfile-extract-file-overwrite.md) | verified | high | 2026-12-16 |
| [YOUKE365 getParamByPathinfo 路由参数覆盖：array_merge($tmp,$_POST,$data,$path_param) 中 QUERY_STRING 解析的 $path_param 最后合并，?controller=../../data/static/advers 盖掉路径推导的 controller 并 require 路径穿越包含](web-php-file-inclusion-youke365-pathinfo-array-merge-controller-traversal-require.md) | verified | high | 2026-12-20 |
| [上传保存名=<原名去点>+time()+rand(1,100)+.jpg 且无回显：按服务器时区爆破秒级时间戳×随机数猜出文件名，再经 views/action 路径穿越 LFI 包含 .jpg 执行](web-php-file-inclusion-upload-timestamp-rand-name-brute-action-lfi.md) | verified | medium | 2026-12-21 |
| [上传内容过滤只查 php 后缀：把 eval 马放 jpg，再用无括号 include 引用执行](web-php-file-inclusion-upload-jpg-no-paren-include-suffix-scoped-filter.md) | verified | medium | 2026-12-13 |
| [上传即 unlink 的 include 题：POST file[] 数组利用 end()/[count()-1] 错位绕过扩展名校验；用 php://filter/string.strip_tags 让 file() 段错误跳过 unlink 留存上传文件，再爆破 rand(100,999) 文件名包含执行](web-php-file-inclusion-upload-unlink-skip-strip-tags-crash-array-filename-bypass.md) | verified | medium | 2026-12-15 |
| [上传即 unlink 的 include 题：扩展名数组元素给 php/. 让 move_uploaded_file 归一化落盘 <rand>.php 而 unlink(<rand>.php/.) 失败留存，二次请求爆破 rand 文件名包含执行](web-php-file-inclusion-upload-unlink-trailing-dot-persist-bruteforce-include.md) | verified | medium | 2026-12-20 |
| [上传即删的 /tmp 瞬时文件与文件包含条件竞争：删除窗口（可被内部 API 请求拉长）内并发上传+包含，先执行再二次落盘稳定 shell](web-php-file-inclusion-upload-then-unlink-race-include-webshell.md) | verified | medium | 2026-11-17 |
| [主题包预览 include preview.tpl 导致 PHP RCE；再利用 ctf 组可写的 root 维护脚本提权读 flag](web-php-file-inclusion-theme-preview-tpl-rce-root-cron.md) | verified | high | 2026-11-06 |
| [信呼OA View.php 的 include_once 被 m/a/surl 三步控制：indexClassAction.getshtml 把 base64 还原的 surl 拼成 .php 路径后包含任意 PHP 文件](web-php-file-inclusion-xinhu-oa-view-mpathname-m-a-surl-base64-include.md) | verified | high | 2026-11-16 |
| [允许上传 docx 的站点用 zip:// 包装器执行包内 PHP：docx 即 ZIP 容器，page=zip://uploads/x.docx%23exploit 直接包含](web-php-file-inclusion-docx-zip-wrapper-upload-php-entry.md) | verified | medium | 2026-11-15 |
| [内容保存落盘为可预测 .dat + state 参数拼接 require：PHP 5.2 用 %00 截掉自动追加的 .php 后缀实现文件包含 RCE](web-php-file-inclusion-self-written-serialized-content-null-byte-include.md) | verified | high | 2026-12-14 |
| [单入口 CMS 的 action 参数未过滤 ../：@include("./inc/lib/".trim($_REQUEST["action"]).".php") 拼接路径，action=../../static/ueditor/ueapi/action_upload 即可包含任意目录的独立脚本，绕开 in_mx 单入口限制](web-php-file-inclusion-single-entry-action-param-traversal-ueditor.md) | verified | high | 2026-12-20 |
| [单点 Session 文件包含的 $_SESSION 变量拼接写码：用 ≤22 字符用户名（`<?=$_SESSION[a].='X'/*` 形式）逐轮给 $_SESSION[a] 追加一个字符，尾随 /* 开注释、靠值首 */ 闭合，拼出含 <?= 与反引号命令的串后包含 sess 文件即执行](web-php-file-inclusion-session-variable-concat-username-append-php-tag.md) | verified | medium | 2026-12-21 |
| [后台头像上传 + admin.php?file= 包含：GIF89a 头 + <script language="PHP"> 绕内容检测，图片后缀经 LFI 解析执行](web-php-file-inclusion-upload-jpg-script-tag-lfi.md) | verified | medium | 2026-11-08 |
| [弱 WAF 去点+首字母校验下包含 pearcmd：file://localhost/ 路径 + 查询串 argv 注入 config-create 写 Webshell](web-php-file-inclusion-pearcmd-file-wrapper-prefix-waf-bypass.md) | verified | high | 2026-12-10 |
| [强制拼接 .php 后缀的 include 绕过：zip:// 包内条目吸收后缀执行压缩包木马](web-php-file-inclusion-zip-wrapper-forced-suffix.md) | verified | high | 2026-11-06 |
| [文件包含双路径内容比较校验绕过：Windows 引号被当作点，文件名 `"/test` 让清洗路径指向不存在的 .test 而原路径仍可包含](web-php-file-inclusion-windows-quote-dot-dual-path-check-bypass.md) | verified | high | 2026-12-14 |
| [文件包含接口 GET 查询串被拦截时改 POST 表单同名参数绕过：过滤只看 GET，include 走 $_REQUEST/$_POST](web-php-file-inclusion-get-query-blocked-post-param-bypass.md) | verified | medium | 2026-12-20 |
| [文件读取接口对 tmpfile 做 mime_content_type 图片校验：php://filter 链生成 GIF89a 头包装任意文件，绕过类型检查读 flag](web-php-file-inclusion-filter-chain-magic-header-mime-bypass.md) | verified | medium | 2026-12-13 |
| [极致CMS（jizhicms）留言详情模板路径包含：@../../ 指向上传图片，模板编译后 include 执行](web-php-file-inclusion-jizhicms-message-template-upload-image-include-rce.md) | verified | medium | 2026-11-09 |
| [某 CMS 后台语言设置 cont1 路径穿越写入 langpref.php：任意页面包含已上传图片马触发 PHP 执行（环境版本 4.7.8）](web-php-file-inclusion-language-pref-path-traversal-image-polyglot-rce.md) | verified | high | 2026-12-14 |
| [某导航系统后台 skin_edit.php 路径穿越写任意 .tpl + 模板引擎 include_php 标签被编译为 include：写入 tpl 的 PHP 代码绕过编译期 <?php 过滤直接执行 getshell](web-php-file-inclusion-theme-tpl-write-include-php-tag-rce.md) | verified | high | 2026-12-21 |
| [熊海CMS 单入口 r 参数 include 的路径长度截断利用：追加超长点号丢弃 .php 后缀，包含任意非 PHP 本地文件（PHP 5.2.17）](web-php-file-inclusion-xhcms-index-r-param-path-truncation.md) | verified | high | 2026-11-15 |
| [登录后 manage.php "File does not exist"：wfuzz 爆破出 LFI 参数 file，用 ../ 目录穿越读任意系统文件](web-php-file-inclusion-manage-file-param-wfuzz-traversal.md) | verified | high | 2026-11-08 |
| [禅道 <11.6 api getModel 越权调用任意 model 方法：editor::save 写文件 + api::getMethod include 代码执行](web-php-file-inclusion-zentao-getmodel-editor-save-getmethod-include-rce.md) | verified | high | 2026-11-18 |
| [禅道 api debug 接口 getMethod 文件包含：filePath 经 safe64 解码，../xxx.php/foo.txt 绕过 basename](web-php-file-inclusion-zentao-api-debug-getmethod-basename-bypass.md) | verified | medium | 2026-11-13 |
| [远程文件包含 RFI：allow_url_include=On 时 include 远程 HTTP 文件直接执行 PHP 代码](web-php-file-inclusion-rfi-http-include-rce.md) | verified | high | 2026-11-14 |
| [通达OA 11.3 任意用户登录获取会话 + 本地文件包含组合 GetShell（综合工具一键利用）](web-php-file-inclusion-tongda-oa-any-user-login-lfi-getshell.md) | verified | medium | 2026-11-14 |
| [通达OA file_folder/swfupload.php 未授权上传：aa.txt/bb.txt（v11 为 SQL 报错回显）泄露随机文件名，gateway.php P 留空免会话包含 getshell](web-php-file-inclusion-tongda-oa-swfupload-aa-bb-txt-filename-gateway-include-getshell.md) | verified | high | 2026-12-14 |
| [通达OA v11.3 手工利用链：删除 Cookie 加 Uid 走任意用户登录取会话，/ispirit/im/upload.php 未授权上传 PHP 内容 jpg，再经 /ispirit/interface/gateway.php 文件包含执行](web-php-file-inclusion-tongda-oa-113-uid-login-im-upload-gateway-lfi.md) | verified | medium | 2026-11-16 |
| [隐藏 lang 参数 LFI + php://filter base64 读 index.php 源码：include 拼接 .php 后缀使 resource=index 生效，源码硬编码口令与页脚署名拼出 SSH 凭据登录主机](web-php-file-inclusion-lang-param-php-filter-source-hardcoded-ssh-credential.md) | verified | medium | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
