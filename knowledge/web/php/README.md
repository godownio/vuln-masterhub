# PHP Web

## 这层是什么

PHP 反序列化、文件包含、RCE 与框架漏洞。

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

- [PHP 反序列化](deserialization/README.md) —— POP 链、魔术方法、Phar 反序列化。
- [PHP 代码执行](rce/README.md) —— 命令执行、代码执行、回调与绕过。
- [PHP 文件包含](file-inclusion/README.md) —— LFI/RFI、伪协议、日志包含与临时文件。
- [PHP open_basedir 绕过](open-basedir-bypass/README.md) —— open_basedir 限制绕过、伪协议、symlink、报错 oracle 与竞态。
- [PHP 框架](framework/README.md) —— ThinkPHP、Laravel、Yii 等框架漏洞。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [.htaccess 关闭 PHP engine 导致目录内 PHP 源码被明文返回](web-php-htaccess-engine-off-source-disclosure.md) | verified | high | 2026-11-05 |
| [74CMS 后台数据库删除 DatabaseController::del 把 name 直接拼到 DATABASE_BACKUP_PATH 交 rmdirs()：name=/../../../../../ 可递归删除任意目录（整站）](web-php-74cms-admin-database-del-name-traversal-rmdirs.md) | verified | high | 2026-12-18 |
| [b2evolution <= 6.8.3 后台文件管理 files.ctrl.php：fm_selected[] 未过滤 ../ 目录遍历，action=delete 任意文件删除、action=file_copy 改名 .txt 绕过扩展名限制任意文件读取（CVE-2017-5480）](web-php-b2evolution-files-ctrl-fm-selected-traversal-delete-read.md) | verified | medium | 2026-12-22 |
| [b2evolution CVE-2017-5539：fm_selected[] 目录遍历修复只用正则 /\/?\.\.\/+/ 拦 ../，用 ..\/ 反斜杠或 ..%252f 双重编码（应用 urldecode 后还原成 ../）绕过，继续任意文件复制读取/删除](web-php-b2evolution-fm-selected-traversal-filter-bypass-backslash-double-urlencode.md) | verified | high | 2026-12-22 |
| [beescms 后台 admin_ajax.php?action=del_pic 把 value 拼在 upload/ 后直接 unlink：../ 目录穿越删除任意文件](web-php-beescms-admin-ajax-del-pic-traversal-unlink.md) | verified | high | 2026-11-15 |
| [BlueCMS user.php 两处 unlink 直接拼接 POST 参数：face_pic3 为空分支与 lit_pic 存在性判断均可删除任意文件](web-php-bluecms-user-face-pic3-lit-pic-arbitrary-file-delete.md) | verified | high | 2026-11-15 |
| [CatfishCMS 后台 removeSlide 参数不一致任意文件删除：isLegalPicture 校验原始 slide_pic，unlink 却删 str_replace(站点域名,'',slide_pic) 后的路径，改 domain 选项即可删任意文件](web-php-catfishcms-removeslide-slide-domain-unlink-file-delete.md) | verified | high | 2026-12-16 |
| [CMS 安装目录残留 install/sql-config/sql.json：未授权读取数据库主机、库名、账号与明文口令](web-php-cms-install-sql-json-unauth-db-credential-disclosure.md) | verified | high | 2026-11-09 |
| [CmsEasy 后台 editcategorytemplate：POST module_name 按 {tag_...} 解析后拼接模板缓存路径，../ 穿越 unlink 删除任意文件](web-php-cmseasy-template-editcategorytemplate-module-name-unlink.md) | verified | high | 2026-11-09 |
| [CmsEasy 后台 image deleteimg：dir 参数未过滤的路径穿越 unlink 任意文件删除](web-php-cmseasy-image-deleteimg-dir-traversal-file-delete.md) | verified | high | 2026-11-09 |
| [CmsEasy 后台模板管理 fetch/del：id 与 tplname 未过滤 ../ 导致任意文件读取与递归目录删除](web-php-cmseasy-template-fetch-del-path-traversal-read-delete.md) | verified | high | 2026-12-14 |
| [DedeCMS CVE-2022-30508：upload.php 的 delete 参数 preg_replace 过滤不严路径穿越任意文件删除](web-php-dedecms-cve-2022-30508-upload-delete-path-traversal.md) | verified | high | 2026-11-14 |
| [DedeCMS V5.7 SP2 会员中心新建图集 album_add.php：未初始化变量 $litpicname 变量覆盖 $litpic 写入 #@__archives.litpic，删除图集触发 dopost=delArc → DelArc → inc_batchup.php @unlink(DEDEROOT.litpic) 任意文件删除（如 /robots.txt）](web-php-dedecms-v57-sp2-album-add-litpicname-var-overwrite-unlink.md) | verified | medium | 2026-12-21 |
| [DedeCMS V6.0.3 后台 file_manage_control.php DeleteFile 未过滤路径：../../ 相对路径任意文件删除](web-php-dedecms-v6-file-manage-delete-path-traversal.md) | verified | high | 2026-11-16 |
| [DedeCMS 后台 update_guide.php files[] 数组参数路径穿越：copy 成功后 unlink 任意文件](web-php-dedecms-update-guide-files-array-copy-unlink.md) | verified | high | 2026-12-11 |
| [DedeCMS（Windows）tags.php 伪造 _FILES 数组触发 uploadsafe 的 getimagesize：借 WinAPI 通配符 < 逐位爆破后台目录，响应无 Upload filetype not allow ! 即命中](web-php-windows-dedecms-tags-fake-files-getimagesize-wildcard-admin-path-brute.md) | verified | medium | 2026-12-21 |
| [eval 型一句话木马写上传页马：?a=fputs(fopen(base64_decode(c2hlbGwucGhw),w),base64_decode(base64_decode(...))) 写出 move_uploaded_file 的 multipart 上传页，再用它传大马](web-php-webshell-one-liner-fputs-upload-shell-double-base64.md) | verified | medium | 2026-12-15 |
| [eyoucms 任意用户登录：get_token 可控 session 键名 + intval(md5) 弱类型绕过后台鉴权，改模板 getshell](web-php-eyoucms-get-token-session-name-intval-md5-admin-bypass.md) | verified | medium | 2026-11-13 |
| [FeiFeiCMS 4.0 后台 DataAction del()/delall() 任意文件删除：$_GET[id] / $_POST[ids] 直接拼到 DATA_PATH._bak/ 后 @unlink 未过滤 ../，先用 Admin-Data-Insert 备份建出 _bak 目录即可删任意文件](web-php-feifeicms-admin-data-del-bak-unlink-traversal.md) | verified | high | 2026-12-18 |
| [FeiFeiCMS 4.0 后台 TplAction del() 任意文件删除：$_GET[id] 经 str_replace 星号转点与 admin_ff_url_repalce 后直接 @unlink($id)，id 传绝对路径 /Users/.../123.txt 即可删任意文件（fileperms 尾三位判断形同虚设）](web-php-feifeicms-admin-tpl-del-unlink-absolute-path.md) | verified | high | 2026-12-18 |
| [HadSky CMS 后台文件管理器 /app/filesmanager/index.php 任意文件创建/写入/删除：mkfile+save 写 PHP webshell](web-php-hadsky-filesmanager-arbitrary-file-write-getshell.md) | verified | high | 2026-11-16 |
| [IBOS 后台数据库恢复 key[] 参数拼接备份目录 unlink：只滤正斜杠，Windows 反斜杠穿越任意文件删除](web-php-ibos-database-restore-key-unlink-traversal.md) | verified | medium | 2026-11-13 |
| [IP-guard WebServer mApplyList 权限绕过 + 任意文件读取（QVD-2024-14103）：getdatarecord 分支跳过登录跳转，tempFile 路径穿越读文件](web-php-ipguard-mapplylist-getdatarecord-auth-bypass-file-read.md) | verified | high | 2026-11-09 |
| [Joomla 2.5.0-3.9.16 管理员提权超级管理员（CVE-2020-11890）：把 Public 组 parent_id 改为不存在的 id，令整棵用户组树的 path 变 null，ACL 祖先检查失效](web-php-joomla-cve-2020-11890-usergroup-tree-null-acl-bypass-escalation.md) | verified | high | 2026-12-13 |
| [Joomla 4 /api/index.php/v1/config/application?public=true 未授权泄露数据库账号口令（CVE-2023-23752）](web-php-joomla-api-config-application-public-db-credential-leak.md) | verified | high | 2026-11-14 |
| [Joomla <3.6.4 前台注册注入 user[groups][]=7 直接注册为管理员（CVE-2016-8869/CVE-2016-8870）：把注册任务从 registration.register 换成已弃用的 user.register](web-php-joomla-cve-2016-8869-8870-user-register-groups-admin-escalation.md) | verified | medium | 2026-12-17 |
| [json_encode(INF) 失败导致内部请求变空包，json_decode(500 错误页) 返回 NULL 绕过 === FALSE 校验](web-php-json-encode-inf-false-jsondecode-null-strict-bypass.md) | verified | high | 2026-11-09 |
| [LuckMall 商城后台图片删除 filepaths 参数直拼 public/images 前缀，路径穿越任意文件删除](web-php-luckmall-admin-file-delete-filepaths-traversal-unlink.md) | verified | high | 2026-11-16 |
| [Magento escapeHtmlWithLinks 的 %1s 占位回填 XSS：escapeHtml 清理后 vsprintf 重新插入自带双引号的 <a href="...">，闭合外层属性造成存储型 XSS](web-php-magento-escapehtmlwithlinks-vsprintf-placeholder-xss.md) | verified | high | 2026-12-15 |
| [MetInfo 6.1.3 后台备份恢复 dodelete_zip 任意文件删除：str_replace('/', '') 只滤正斜杠，Windows ..\ 反斜杠穿越 unlink](web-php-metinfo-dodelete-zip-backslash-unlink-traversal.md) | verified | high | 2026-12-17 |
| [MetInfo config_safe.php 在 PHP-TS 构建下直接访问返回源码：从 <?php/*net_webkeys*/?> 明文读出 authcode 加密密钥](web-php-metinfo-config-safe-php-ts-source-leak.md) | verified | medium | 2026-12-17 |
| [OpenSNS 后台主题打包下载 theme 参数未过滤 ../，PclZip 打包 OS_THEME_PATH 之外的任意文件/目录并下载](web-php-opensns-theme-packagedownload-path-traversal-arbitrary-file-download.md) | verified | medium | 2026-11-17 |
| [OSSN staticimage 未认证预览接口：image 参数双重 base64 + Blowfish-ECB 解出路径，validate_filepath 只滤 ../ 与反斜杠，绝对路径直达 file_get_contents 任意文件读取（CVE-2020-10560）](web-php-ossn-staticimage-site-key-encrypted-path-file-read.md) | verified | high | 2026-12-13 |
| [PHP 5 十六进制数字串弱比较门禁绕过：逐字符禁止 1-9 数字后再用 == 对比 54975581388，提交 0xccccccccc 即可（0x 字符串按数值参与比较）](web-php-hex-numeric-string-loose-compare-digit-filter-bypass.md) | verified | high | 2026-12-20 |
| [PHP 7 in_array 未开 strict 且数组含 0：提交非数字字符串（0a）与 0 松散相等，绕过三个 rand 随机数的门禁直接进 flag 分支](web-php-in-array-loose-compare-zero-string-gate-bypass.md) | verified | medium | 2026-12-21 |
| [PHP `$_REQUEST` 过滤 + `$_GET` 取值的同名参数遮蔽绕过：request_order=GP 下 POST 同名值覆盖 `$_REQUEST`，业务仍读到 GET 原值](web-php-request-order-post-shadow-request-filter-get-bypass.md) | verified | medium | 2026-12-13 |
| [PHP `intval($k) !== $n || $k === $n` 门禁绕过：提交对应数字字符串，intval 数值相等而 `===` 因类型不同为假](web-php-intval-strict-inequality-numeric-string-gate-bypass.md) | verified | high | 2026-12-20 |
| [PHP `preg_replace` 字符类里未转义连字符变成范围：`[^a-z.-_]` 误放行 `/` 与数字，token 拼路径穿越后 unlink 任意文件](web-php-preg-replace-charclass-hyphen-range-traversal-unlink.md) | verified | high | 2026-12-13 |
| [PHP copy() 源 URL 未校验：file:// 读服务器任意文件并借业务回显（兼 SSRF）](web-php-copy-source-file-scheme-arbitrary-read.md) | verified | high | 2026-12-14 |
| [PHP extract($_GET) 变量覆盖：覆盖 $k 为空让 file_get_contents 失败返回空、$uid 置空用空串松散比较通过校验拿 flag](web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare.md) | verified | medium | 2026-12-16 |
| [PHP FFI 解析共享库长度越界读：FFI::string 按 0x130 读 0x100 缓冲区泄露相邻 .bss 密码（off-by-null 改指针低位变体）](web-php-ffi-parser-size-overread-leak-bss-password.md) | verified | medium | 2026-12-14 |
| [PHP intval($num,0) 八进制解析绕过数字门禁：?num=010574 同时满足松散比较 !=4476 与 intval(...,0)==4476](web-php-intval-base0-octal-numeric-gate-bypass.md) | verified | high | 2026-12-12 |
| [PHP parse_str 参数名规范化绕过 IDS/IPS/WAF：%5b/%5f/%00/前导 %20 让按原始串匹配参数名的规则失效，$_GET 仍解析出同名键](web-php-parse-str-param-name-normalization-ids-waf-bypass.md) | verified | high | 2026-12-15 |
| [PHP QUERY_STRING 校验与 $_GET 拼接解析差异：timestamp[day]$ 注入 .php 后缀写 webshell](web-php-query-string-get-parser-differential-upload.md) | verified | medium | 2026-11-07 |
| [PHP strpos 黑名单真值判断缺陷：被禁字符放首位时返回 0 被当 false 绕过](web-php-strpos-blacklist-first-byte-weak-compare-bypass.md) | verified | high | 2026-11-15 |
| [PHP strpos()==0 与 false 弱比较：URL 只要含白名单词就反向关掉 WAF 总开关（ZZCMS stopsqlin）](web-php-strpos-eq-zero-false-compare-waf-gate-bypass.md) | verified | high | 2026-11-16 |
| [PHP Warning 提前输出导致 CSP 响应头失效](web-php-warning-header-already-sent-csp-bypass.md) | verified | medium | 2026-11-05 |
| [PHP webshell 用 \r 回车覆盖隐藏：cat/more 只显示后半段正常文本，文件里的 eval 木马仍可执行](web-php-webshell-carriage-return-terminal-hide.md) | verified | high | 2026-11-17 |
| [PHP 中 = 的优先级高于 and：$c = is_numeric($a) and is_numeric($b) 实际等价于 ($c = is_numeric($a)) and ...，$b 的校验被丢弃，只满足 $a 即可绕过复合条件](web-php-assignment-and-precedence-validation-bypass.md) | verified | medium | 2026-12-21 |
| [PHP 内置开发服务器（php -S）被畸形/流水线请求读出 .php 源码：先拿源码再打通后续反序列化链](web-php-builtin-server-malformed-request-php-source-disclosure.md) | verified | low | 2026-11-09 |
| [PHP 参数名前导空白解析差异绕过 WAF：?%20num= 被 PHP 还原为 num 而 WAF 按原始串放行](web-php-param-name-leading-space-parser-differential.md) | verified | high | 2026-11-14 |
| [PHP 参数名未闭合 `[` 的解析回退：`[` 变 `_` 且其后的点号保留，可构造 `$_POST["__a.b"]` 这类带点键名](web-php-param-name-unclosed-bracket-dotted-key.md) | verified | medium | 2026-12-13 |
| [PHP 变量注册规范化绕过 WAF：键值 URL 解码、变量名 %00 截断与空格/点/[ 转下划线](web-php-variable-name-normalization-waf-bypass.md) | verified | high | 2026-11-15 |
| [PHP 同值 unset 循环 + extract 重建 $_GET 超全局绕过按参数键名匹配的 waf：POST 提交 _GET[...] 数组触发代码自带 unset，waf($_GET) 被跳过](web-php-var-overwrite-post-get-key-unset-extract-superglobal-waf-bypass.md) | verified | high | 2026-12-20 |
| [PHP 域名校验绕过：REQUEST_URI 首字符为点号使 stripos 返回 0 绕过点号过滤，parse_url 取不到 host 后拼接 http://<REMOTE_ADDR> 令 @ 前 IP 变 userinfo，host 解析为攻击者指定域名](web-php-parse-url-host-check-remote-addr-prepend-at-userinfo-stripos-first-dot-bypass.md) | verified | high | 2026-12-20 |
| [PHP 域名校验绕过：请求行改写成绝对 URI 形式（GET http://<白名单域名>?...）直接控制 $_SERVER['REQUEST_URI']，让 parse_url(..., PHP_URL_HOST) 解析出白名单域名命中特权分支](web-php-parse-url-request-uri-host-absolute-form-request-line-bypass.md) | verified | high | 2026-12-21 |
| [PHP 复合数值边界绕过：intval("2023e1") 按前缀得 2023，而 "2023e1"+1 按科学计数法得 20231，两处口径不一致](web-php-intval-prefix-arithmetic-scientific-gate-bypass.md) | verified | medium | 2026-12-13 |
| [PHP 多重字符串约束绕过：前导零补齐 strlen 字节数 + 尾缀全角＄让无 /u 正则命中且 is_numeric 为假 + PHP 5 弱比较按前导数字等于整数](web-php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass.md) | verified | high | 2026-12-20 |
| [PHP 密码策略正则（graph≥12、分段≥6、字符类≥3）叠加弱比较 "42" == $password：科学计数法 42.00e+00000 同时通过复杂度与数值比较](web-php-password-policy-charclass-regex-scientific-notation-loose-compare.md) | verified | high | 2026-12-20 |
| [PHP 应用层变量变量注册的黑名单绕过：超全局名 _POST 作请求参数键 + 同名 Cookie 让 isset($_COOKIE) 检查短路，展开后覆盖 $GLOBALS](web-php-var-overwrite-superglobal-key-cookie-isset-globals-bypass.md) | verified | medium | 2026-12-14 |
| [PHP 数值前缀/宽松比较绕过：score=300abc 通过 >=300 校验](web-php-loose-numeric-prefix-score-bypass.md) | verified | high | 2026-11-06 |
| [PHP 数值网关绕过：科学计数法长尾数同时通过 is_numeric、松散等于目标值与禁用数字的字符串检查](web-php-scientific-notation-numeric-gate-bypass.md) | verified | high | 2026-12-11 |
| [PHP 数字门禁绕过：1e9 同时通过 is_numeric、intval($x)==$x、strlen<=3 且大于 999999999](web-php-1e9-scientific-intval-length-gate-bypass.md) | verified | medium | 2026-12-13 |
| [PHP 数组与整数比较恒为真：把数值参数传成空数组（?n[]=）绕过“不能太小、也不能太长”的门禁校验](web-php-array-gt-int-empty-array-param-gate-bypass.md) | verified | medium | 2026-12-19 |
| [PHP 数组参数续链：cc[]= 让 substr()/sha1() 同时返回 NULL 过 === 严格比较，打开 foreach($_GET) $$ 变量覆盖，再把 assert("$bb == $cc") 的 $bb 覆盖为 var_dump(...);// 执行代码](web-php-array-null-strict-compare-varvar-assert-string-injection.md) | verified | high | 2026-12-20 |
| [PHP 文件下载接口 filename+token：token 是以 .key 为密钥对 filename 的加密值，复刻加密函数即可为 /flag 等任意文件算出 token 读取任意文件](web-php-download-filename-token-encrypt-key-file-forge-read.md) | verified | low | 2026-12-22 |
| [PHP 源码审计硬编码 SM4 默认密钥：StringUtil::encrypt 的 $key='xiaoyewl' 复用 decrypt() 还原后台口令](web-php-hardcoded-sm4-default-key-password-decrypt.md) | verified | medium | 2026-11-09 |
| [PHP 源码插入 U+202E（RLO）双向覆盖符反转行显示：显示顺序与字节序相反，`$` 后紧跟 RLO 时变量名含控制符与原变量不同，配合 GET 变量变量覆盖过 `$$a !== $k1`](web-php-unicode-rlo-source-display-reverse-varvar-bypass.md) | verified | medium | 2026-12-20 |
| [PHP 源码级 QUERY_STRING 检查绕过：用 A.A[] / A+A[] 让参数名规范化为 A_A 避开原始串匹配，再用数组比较跳过数值与字符串判断](web-php-query-string-param-normalization-array-compare-bypass.md) | verified | high | 2026-12-20 |
| [PHP 空白符隐写隐藏 webshell：分号后近 300KB 制表符/空格按 8 位编码，自解码写空白名文件并 include](web-php-webshell-whitespace-steganography-self-decode.md) | verified | high | 2026-11-18 |
| [PHP 读写函数经 tsrm_realpath 规范化而 file_exists/unlink 不规范化：用 xxxxx/../test.php（Linux）、test.php:test / test.ph<（Windows）或 php://filter 让写入成功但删除失败，绕过清理逻辑让文件残留](web-php-write-read-realpath-unlink-delete-bypass.md) | verified | medium | 2026-12-21 |
| [phpMyWind 5.3 后台 update.php 的 filename 参数任意文件读取：读 include/conn.inc.php 取数据库口令，配合 /include/ 目录索引泄露](web-php-phpmywind-admin-update-filename-arbitrary-file-read.md) | verified | medium | 2026-12-15 |
| [phpweb 前台任意文件上传：post.php act=appcode 回显 md5(strrev(dbUser.dbPass)) 密钥，appplus.php 用该密钥伪造 m 校验后上传 shell 到 update 目录](web-php-phpweb-post-appcode-secret-leak-appplus-upload.md) | verified | high | 2026-12-14 |
| [phpwind 9.0.2 后台 appcenter delFile 任意文件删除：file 参数无过滤直拼 ATTACH_PATH，file=/../data/install.lock 穿越删除](web-php-phpwind902-appcenter-delfile-arbitrary-file-delete.md) | verified | high | 2026-12-18 |
| [phpwind 9.0.2 后台备份批量删除任意文件夹：escapePath 默认不删 .. 且目录正则未锚尾，files[] 以 ../ 穿越出备份目录递归删除](web-php-phpwind902-backup-batchdelete-folder-traversal.md) | verified | high | 2026-12-18 |
| [PicHome textviewer 模块 src 参数直接 urldecode 后进 file_get_contents：任意路径文件读取（CVE-2025-1743）](web-php-pichome-textviewer-src-file-get-contents-arbitrary-read.md) | verified | high | 2026-12-10 |
| [PigCMS action_export 未授权数据库导出：backup 目录 .sql 可匿名下载，泄露管理员口令哈希](web-php-pigcms-database-export-backup-sql-unauth-download.md) | verified | medium | 2026-11-16 |
| [REQUEST_URI 路径前置多斜杠使 parse_url 返回 false：基于 query 的 WAF 检查被跳过，$_GET 仍解析恶意参数](web-php-request-uri-leading-slash-parse-url-false-waf-bypass.md) | verified | high | 2026-11-17 |
| [SeaCMS 9.92 变量覆盖伪造管理员会话：_SESSION[sea_admin_id] 越权 + 普通用户登录写入 hashstr 过双校验，后台功能写 PHP getshell](web-php-seacms-variable-override-session-admin-hashstr-getshell.md) | verified | high | 2026-12-14 |
| [SuiteCRM Campaigns 向导接口前缀参数覆盖 SugarBean 内部属性：table_name 与 field_defs 可控导致任意表任意字段 INSERT](web-php-suitecrm-campaigns-wizard-prefix-overwrite-arbitrary-insert.md) | verified | high | 2026-12-14 |
| [taocms 后台文件管理任意文件操作：download/save/create/del 路径可控，读文件、写 PHP 与目录穿越删除](web-php-taocms-file-manager-arbitrary-read-write-delete.md) | verified | high | 2026-11-14 |
| [taoCMS 后台默认口令泄露：登录页源码 title 属性写明"默认为admin/默认为tao"，直接登录后台](web-php-taocms-default-admin-credential-title-leak.md) | verified | high | 2026-12-11 |
| [ThinkCMFX 2.2.3 前台头像 do_avatar 任意文件删除：str_replace('/', '') 只滤正斜杠，Windows ..\ 反斜杠穿越 sp_delete_avatar → Storage::unlink](web-php-thinkcmfx-do-avatar-backslash-unlink-arbitrary-file-delete.md) | verified | medium | 2026-12-19 |
| [ThinkPHP 5.1 词库导入 file_get_contents(ROOT_PATH.words) 路径穿越任意文件读取：内容入库后经词库列表回显](web-php-thinkphp51-words-import-file-get-contents-traversal-read.md) | verified | medium | 2026-11-15 |
| [TinyShop 后台两处任意文件删除：AdminController back_del 的 back 直拼 `$database_path` 后 unlink，plugin uninstall_widget 的 widget 经 widgetPath 拼 `install.lock` 后 unlink](web-php-tinyshop-admin-back-del-uninstall-widget-arbitrary-file-delete.md) | verified | medium | 2026-12-16 |
| [WAF 只原地过滤 $_GET/$_POST（$_REQUEST 是副本不受影响，REQUEST_URI 回写仅 addslashes+htmlspecialchars）：eregi 黑名单用 %00 截断避免 exit，extract($_REQUEST) 还原恶意 message_id 完成 SQL 注入](web-php-extract-request-superglobal-copy-eregi-null-truncate-sqli.md) | verified | high | 2026-12-20 |
| [WAF 白名单只判 $_GET['p']!='admin'：伪静态 admin.html 使整段 POST 不过滤，$$ 变量注册再用 POST p=apidata 覆盖路由 $p 直达目标模块](web-php-waf-whitelist-get-p-admin-post-unfiltered-variable-overwrite.md) | verified | high | 2026-12-20 |
| [WAF 的 filtering 只覆盖 $_GET/$_POST/$_REQUEST，$_COOKIE 仅过 addslashes：旧 PHP 默认 $_REQUEST 含 Cookie，Cookie 里直接 message_id=0 union select … 经 extract($_REQUEST) 注入](web-php-cookie-channel-unfiltered-waf-extract-request-sqli.md) | verified | high | 2026-12-20 |
| [Web 根目录内无 .php 扩展名的 PHP 视图文件可直接下载泄露源码：/views/<name> 被当静态文本返回，配合 require_once views/ 前缀包含暴露模板与调试入口](web-php-source-disclosure-extensionless-view-script-direct-access.md) | verified | low | 2026-12-21 |
| [WeEngine 0.8 后台导航图标 iconfile 入库、删除分类时 file_delete($row['icon']) 直接 unlink：二次存储型任意文件删除](web-php-weengine-category-icon-file-delete.md) | verified | medium | 2026-12-13 |
| [Windows PHP 函数通配符 oracle 逐位猜解目录/文件名：<（0+ 字符）拼已猜前缀，用 getimagesize 等函数的返回差异逐字符扩展，无长度限制](web-php-windows-wildcard-function-oracle-name-guess.md) | verified | medium | 2026-12-21 |
| [Windows PHP 文件函数文件名猜测：通配符 <<（file_get_contents("abcdef<<")）与 8.3 短文件名 ~1/~2 匹配部分已知的备份/临时文件名](web-php-windows-filename-wildcard-shortname-guess-read.md) | verified | medium | 2026-12-15 |
| [Windows 下 PHP mkdir() 的 ZTS/NTS 与 recursive 分支差异：路径含 ? 或 * 被 virtual_file_ex 拒绝（Invalid path），NTS+recursive=false 走 CreateDirectoryW 不检查；WordPress 图像 RCE PoC 用 # 代替 ? 绕过](web-php-windows-mkdir-zts-nts-question-mark-virtual-file-ex-check.md) | verified | high | 2026-12-17 |
| [Windows 宝塔面板 BtSoft 配置取证：读 admin_path/port/default.pl/default.db 登录面板，删除禁用函数恢复命令执行](web-php-bt-panel-windows-btsoft-credential-disabled-function-unlock.md) | verified | high | 2026-11-17 |
| [WooCommerce shop manager 任意文件删除：remove_log 把 $_REQUEST["handle"] 直接拼到 wp-content/wc-logs/ 后 unlink 无路径校验，handle=../../plugins/woocommerce-3.4.5/woocommerce.php 删插件主文件禁用插件（3.4.6 修复）](web-php-wordpress-woocommerce-remove-log-handle-path-traversal-unlink.md) | verified | high | 2026-12-20 |
| [WordPress <= 4.9.6 任意文件删除：editattachment 直接把 $_POST['thumb'] 写进附件 meta，删附件时 wp_delete_attachment 用它拼路径 unlink，删 wp-config.php 后重装接管](web-php-wordpress-editattachment-thumb-post-param-unlink-file-delete.md) | verified | high | 2026-12-21 |
| [WordPress File Upload（CVE-2024-9047）：wfu_file_downloader.php 用请求参数把用户态切换为 Cookie，自造下载票据与存储路径后 fopen 路径遍历任意文件读取](web-php-wordpress-wp-file-upload-cve-2024-9047-cookie-state-path-traversal-file-read.md) | verified | high | 2026-12-12 |
| [WordPress Media Library Assistant <2.82 mla-file-downloader.php 未授权任意文件下载：mla_download_file 只做 wp-content 前缀校验与 .. 黑名单，绝对路径直读插件源码/上传文件](web-php-wordpress-mla-downloader-unauth-arbitrary-file-download.md) | verified | high | 2026-12-13 |
| [WordPress wp_authenticate 后门：修改 pluggable.php 把登录明文账号密码落盘或外带 C2](web-php-wordpress-wp-authenticate-plaintext-credential-backdoor.md) | verified | high | 2026-11-12 |
| [WordPress 作者权限任意文件删除（CVE-2018-12895）：edit_post 直接继承 $_POST 可改任意 meta，wp_delete_attachment 用受控 _wp_attached_file/thumb 拼路径后 unlink](web-php-wordpress-edit-post-meta-attached-file-arbitrary-delete.md) | verified | medium | 2026-12-14 |
| [WordPress 插件后台入口定位：沿 include 链与 add_action('admin_menu')/add_menu_page/add_submenu_page 的 menu_slug 构造 admin.php?page= 可达 URL](web-php-wordpress-plugin-admin-entry-menu-slug-url-construction.md) | verified | high | 2026-12-14 |
| [WordPress 数据库密码复用为后台管理员密码：用 wp-config.php 泄露的 DB_PASSWORD 直接登录 wp-admin](web-php-wordpress-db-password-reuse-admin-login.md) | verified | high | 2026-12-20 |
| [WordPress 配置与旧数据库备份泄露：phpass 破解历史账户并复用至宿主机 SSH](web-php-wordpress-backup-sql-phpass-credential.md) | verified | high | 2026-11-05 |
| [wuzhicms 后台模板管理 listing：dir 用「.....///」重组绕过 str_replace 黑名单，glob 列出服务器任意目录](web-php-wuzhicms-template-listing-glob-dir-traversal.md) | verified | high | 2026-11-14 |
| [wuzhicms 附件管理 del 的 url 参数未经路径归一化：不在附件表即 my_unlink(ATTACHMENT_ROOT.$path) 删除服务器任意文件](web-php-wuzhicms-attachment-del-url-arbitrary-file-delete.md) | verified | high | 2026-11-14 |
| [xdcms 3.0.1 data 模块 delete 任意目录删除：file 参数拼接 DATA_PATH/backup 后 ../ 遍历，opendir/unlink/rmdir 清空任意目录](web-php-xdcms-data-delete-path-traversal-unlink-dir.md) | verified | high | 2026-11-17 |
| [XXXDISK 网盘前台未授权 Getshell：user_login 只 302 不 exit 放行上传 + Windows ADS 文件名 1.php:$data 绕黑名单 + ajax.php unserialize+iconv GBK 宽字节注入回显随机文件名](web-php-xxxdisk-unauth-upload-ads-iconv-sqli-filename-getshell.md) | verified | medium | 2026-12-15 |
| [YXcms 后台两处任意文件删除：files/del 的 fname 逗号转斜杠并递归 del_dir、photo/delpic 的 picname 直拼双 unlink](web-php-yxcms-admin-files-del-photo-delpic-arbitrary-file-delete.md) | verified | high | 2026-11-16 |
| [ZBlog 掌握数据库写权限后按 md5(md5(明文).guid) 构造管理员密码哈希改库登录后台，主题管理上传主题包落 PHP](web-php-framework-zblog-member-guid-md5-admin-hash-forge-backend.md) | verified | medium | 2026-12-12 |
| [ZBZCMS include/up.php 未授权任意文件删除：run=del 直收 POST url 交 unlink，无路径与鉴权限制](web-php-zbzcms-up-php-run-del-arbitrary-file-delete.md) | verified | high | 2026-11-16 |
| [ZZCMS 8.2 user/adv.php?action=modify 的 oldimg 未过滤直接 ../ 拼接 unlink：路径穿越删任意文件；另类用法不打 install.lock 重装，而是删 inc/stopsqlin.php 全局过滤脚本，让后续 POST 的尖括号不再被 htmlspecialchars 实体化](web-php-zzcms-adv-oldimg-unlink-path-traversal-delete-global-filter-stopsqlin.md) | verified | high | 2026-12-21 |
| [ZZCMS user/del.php 按数据库 img 字段二次拼接 unlink：先用 user/zssave.php 发布信息把 img 改成 /install/install.lock，再触发删除删锁重装 getshell](web-php-zzcms-del-php-img-db-field-secondary-unlink.md) | verified | medium | 2026-12-20 |
| [ZZCMS 后台 dl_data.php filename 路径穿越任意文件删除：action=del 时直接拼接 ../dl_excel/ 后 unlink](web-php-zzcms-dl-data-filename-traversal-arbitrary-file-delete.md) | verified | high | 2026-12-14 |
| [任意文件读取读宝塔面板 admin_path.pl 隐藏安全入口与 default.db 管理员 MD5：破解后登录面板终端 getshell](web-php-bt-panel-lfi-admin-path-defaultdb-credential-takeover.md) | verified | high | 2026-12-14 |
| [双 WAF 的 $_REQUEST 视图错位：WAF1 遍历 $_REQUEST 只看到参数名点号归一化后被 i.d=123 覆盖的末值，WAF2 再从 REQUEST_URI 原串把 i_d=payload 回写进 $_REQUEST → 绕过双 WAF SQL 注入](web-php-request-uri-rewrite-dot-param-hpp-dual-waf-sqli-bypass.md) | verified | high | 2026-12-20 |
| [变量覆盖漏掉 _FILES：用 GET 构造 _FILES[file][tmp_name] 控制上传校验失败分支的 unlink，任意删除文件（可删安装锁重装 getshell）](web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete.md) | verified | medium | 2026-12-14 |
| [安装锁校验只弹窗/跳转不 exit：FengCms、Simple-Log 判断已安装后逻辑继续往下走，仍可重装重置站点](web-php-missing-exit-installer-lock-reinstall.md) | verified | medium | 2026-12-13 |
| [宝塔面板 default.db 离线篡改接管：导出 SQLite users 表，按 salt 插入管理员行后覆盖回服务器登录面板](web-php-bt-panel-default-db-user-table-admin-takeover.md) | verified | high | 2026-11-15 |
| [宝塔面板 phpMyAdmin 未授权直接登录数据库（Linux 7.4.2 / Windows 6.8）](web-php-bt-panel-phpmyadmin-unauth-direct-login.md) | verified | medium | 2026-11-14 |
| [宝塔面板默认口令 + 计划任务 Shell 脚本：以 root 周期执行 bash /dev/tcp 反弹并下载 C2](web-php-bt-panel-default-credential-scheduled-task-reverse-shell.md) | verified | medium | 2026-11-16 |
| [已安装 PHP CMS 残留 install.php：安装锁只置 $ierror 不 exit，访问 ?step=5 配置步骤页仍用 base.inc.php 的已存值回填表单，回显数据库主机/账号/口令/库名](web-php-install-step-config-form-db-credential-disclosure.md) | verified | medium | 2026-12-21 |
| [帝国CMS 数据库直写创建后台管理员：enewsuser 与 enewsuseradd 双表缺一不可](web-php-empirecms-db-insert-admin-enewsuseradd.md) | verified | high | 2026-11-15 |
| [微擎后台 cloud dock download 签名伪造：借 authkey 与 cloud_transtoken 还原 md5 签名写入任意 PHP 文件](web-php-weengine-cloud-dock-download-signature-file-write.md) | verified | high | 2026-12-14 |
| [微擎后台木马查杀「查看文件」任意读取站点文件：读 data/config.php 取 authkey 与 Windows 大写路径绕过](web-php-weengine-trojan-scan-view-file-read.md) | verified | high | 2026-12-14 |
| [微擎源码与数据库备份泄露：利用 md5(口令+salt+authkey) 离线还原后台管理员口令](web-php-weengine-backup-authkey-password-crack.md) | verified | high | 2026-12-14 |
| [拿到 MySQL root 后直接 UPDATE Joomla 用户表覆盖管理员口令哈希进入后台](web-php-joomla-db-root-reset-admin-password-hash.md) | verified | high | 2026-11-08 |
| [拿到 WordPress 数据库凭据后直改 wp_users 密码哈希接管后台，再读取密码管理插件存储的 SSH 私钥](web-php-wordpress-db-hash-update-plugin-credential-harvest.md) | verified | medium | 2026-11-12 |
| [数据库还原把文件内容当 SQL 执行：语句写入 md5(当天时间戳+库用户+库密码) 命名的 Web 可读日志，任意文件经日志外带](web-php-db-restore-file-content-sql-log-predictable-exfil.md) | verified | high | 2026-12-14 |
| [文件读取只拦字面量 "./" 且目录白名单任一段命中：Windows 下 ..\ 反斜杠穿越读取任意文件](web-php-backslash-dotdot-component-whitelist-arbitrary-read.md) | verified | high | 2026-12-14 |
| [某网络监控系统 4 个 CVE（CVE-2018-8733/8734/8735/8736）组合链：未认证配置页改 DB 账号放大 SQLi → 读 API Key → API 建管理员 → 认证后命令注入 → sudoers NOPASSWD 可写脚本提权，拼成未认证 root RCE](web-php-monitoring-app-cve-2018-873x-chain-unauth-root-rce.md) | verified | high | 2026-12-21 |
| [泛微 e-office 语言包保存接口目录穿越：target_lang_code/module 拼路径覆写任意 PHP 文件](web-php-eoffice-lang-trans-save-traversal-php-file-overwrite.md) | verified | high | 2026-12-13 |
| [源码隐藏参数：Unicode Bidi 控制符构造不可见 GET 参数名](web-php-unicode-bidi-hidden-get-parameter.md) | verified | high | 2026-11-06 |
| [独角数卡 dujiaoka 管理员口令哈希复现：固定盐 + bcrypt 替换登录](web-php-dujiaoka-admin-password-hash-reproduce.md) | draft | medium | 2026-11-06 |
| [电影 CMS data/like.php 的 play 参数 base64 解码后直传 file_get_contents：未授权任意文件读取（读后正则加工回显）](web-php-moviecms-like-play-base64-file-get-contents-arbitrary-read.md) | verified | high | 2026-12-16 |
| [禅道 editor edit 后台 filePath Base64 穿越：realpath 后仅校验应用根前缀，读取 config/my.php 等应用内任意文件](web-php-zentao-editor-edit-base64-pathtraversal-file-read.md) | verified | high | 2026-12-13 |
| [禅道后台 backup/editor 控制器路径穿越与任意路径删除](web-php-zentao-backup-editor-arbitrary-file-delete.md) | verified | high | 2026-11-05 |
| [稻草人企业站（DCR CMS）请求参数注册全局变量致任意文件删除 x2：fmanage_action 的 unlink(WEB_DR.$cpath) 与 cache_clear 的 tpl_dir 递归删目录](web-php-dcr-cms-variable-register-unlink-dir-arbitrary-delete.md) | verified | high | 2026-12-16 |
| [苦菊OA dbbackup.class.php del() 拼接 data_dir 未过滤 ../ 任意文件删除](web-php-oa-dbbackup-del-choice-traversal.md) | verified | high | 2026-11-17 |
| [金微手机商城后台文件删除 dir 参数未过滤：dir=./ 回到根目录删除任意文件](web-php-jms-backend-file-delete-dir-traversal.md) | verified | low | 2026-11-18 |
| [齐博CMS v7 后台任意文件/目录删除：mysql 删除备份把 $baktime 直拼 cache/mysql_bak/ 交 del_file() 无过滤 unlink，baktime=../hack 跳出目录](web-php-qibo-cms-admin-mysql-del-baktime-del-file-arbitrary-delete.md) | verified | high | 2026-12-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
