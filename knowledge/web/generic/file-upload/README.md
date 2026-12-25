# 文件上传

## 这层是什么

上传绕过、解析漏洞、竞争与二次利用。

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
| [.htaccess auto_append_file + php://filter base64-decode：上传纯文本实现 PHP 代码执行](web-generic-file-upload-htaccess-auto-append-php-filter-base64.md) | verified | high | 2026-11-06 |
| [.NET ashx 处理器参数未知时的突破：从前端 JS 配置读出 method 分发值，未授权 DoWebUpload 直接落 aspx webshell](web-generic-file-upload-ashx-method-dispatch-frontend-js-unauth-aspx.md) | verified | high | 2026-11-08 |
| [.NET multipart 解析差异绕 WAF：Content-Type 用逗号与空白分隔 boundary、Content-Disposition 前缀垃圾仍可取 filename 保存 aspx](web-generic-file-upload-dotnet-multipart-parser-differential-waf-bypass.md) | verified | medium | 2026-11-16 |
| [.NET MVC UploadImage 信任请求头 X-File-Type/X-File-Extension：扩展名原样按 MD5 命名落盘 Uploads/XamlLabelImage，大写 .ASP 绕过 asp 删除 getshell](web-generic-file-upload-dotnet-uploadimage-x-file-extension-header-md5-uppercase-asp.md) | verified | high | 2026-12-17 |
| [.NET MVC 上传黑名单只拦 .asp/.aspx：.ashx/.cshtml/.asmx 等 IIS 可解析扩展绕过](web-generic-file-upload-dotnet-blacklist-only-asp-aspx.md) | verified | medium | 2026-11-07 |
| [.NET uploadPicture 无后缀校验覆盖上传：aspx webshell 直接 getshell](web-generic-file-upload-dotnet-uploadpicture-aspx-webshell.md) | verified | high | 2026-11-05 |
| [.NET 分片上传 Chunked 接口 pathkey/filename 可控：无扩展名校验合并写入 aspx webshell](web-generic-file-upload-dotnet-chunked-pathkey-filename-aspx-webshell.md) | verified | high | 2026-11-07 |
| [.NET 头像上传先领 ticket 且 ticket 与文件名绑定：为 .ashx 申请 ticket 后上传，绕过扩展名限制落 WebShell](web-generic-file-upload-dotnet-ticket-filename-binding-ashx-webshell.md) | verified | high | 2026-12-09 |
| [.NET 考试系统 MyUpload.ashx 分片上传尾点绕过白名单：Path.GetExtension 空后缀跳过检查，File.Move 尾点落盘 .asp](web-generic-file-upload-yqexam-slicesave-trailing-dot-filemove-asp.md) | verified | medium | 2026-11-14 |
| [5iSNS 内容付费系统组合链：前台文档 zip 不可直接利用 → SQL 盲注读 5isns_file.sha1 与 file.savename → 无鉴权 doc-upload 重传与 savename 同名 zip 触发 xn_unzip 解压到 upload/docview/<savename>/ getshell](web-generic-file-upload-5isns-doc-sha1-reupload-xn-unzip-docview-getshell.md) | verified | high | 2026-12-15 |
| [7-Zip 解压符号链接任意文件写入（CVE-2025-55188）写 cron 提权](web-generic-file-upload-7zip-cve-2025-55188-symlink-cron-rce.md) | verified | high | 2026-11-06 |
| [74CMS 企业会员 Logo 接口 sendCompanyLogo：data URI 的 image/php 子类型被拼成 .php 后缀，base64 内容写入 upload/company_logo 并回显路径 getshell（CVE-2024-2561）](web-generic-file-upload-74cms-company-logo-data-uri-php-webshell.md) | verified | high | 2026-12-11 |
| [AdonisJS bodyparser 上传文件名路径穿越任意文件写](web-generic-file-upload-adonisjs-bodyparser-filename-traversal.md) | verified | high | 2026-11-05 |
| [AI 内容检测只扫前 1KB + .htaccess AddType：2KB 填充后上传 PHP webshell](web-generic-file-upload-ai-first-1kb-scan-padding-htaccess-webshell.md) | verified | high | 2026-11-06 |
| [Apache Ant 1.9.11 ZipSlip：startsWith('../') 用 './../../' 绕过 + 上传 filename 目录穿越覆盖 Enjoy 模板](web-generic-file-upload-ant-zipslip-leading-dotdot-prefix-bypass.md) | verified | high | 2026-11-06 |
| [Apache 多后缀解析 + 大写 PHP 绕过删除过滤：上传 mirai.PHP.png.zip，解压后 .php.png 仍被 Apache 按 PHP 执行；程序按小写 php 删除含 php 的文件时删不掉 .PHP.png](web-generic-file-upload-apache-multi-extension-php-png-uppercase-delete-bypass.md) | verified | medium | 2026-12-20 |
| [Apache 未禁用 .htaccess 时上传分布式配置，将图片后缀交给 PHP 解析](web-generic-file-upload-htaccess-handler-override.md) | verified | high | 2026-11-05 |
| [areaManagementUpdate 登录校验失败只 log 无 return：未授权继续执行 uploadFile，保留原扩展名写入 Web 目录落 JSP webshell](web-generic-file-upload-login-check-no-return-unauth-jsp-upload.md) | verified | high | 2026-12-16 |
| [Artery ERP FormStudioUpdater#uploadStudioFile 任意文件写入：XML 的 filename/filepath 穿越写 jspx](web-generic-file-upload-artery-erp-formstudioupdater-uploadstudiofile.md) | verified | medium | 2026-11-07 |
| [Artery ERP 两处未授权文件上传：DiskFileItemFactory 不校验后缀，jspx 落入 webapps/ROOT/attachments](web-generic-file-upload-artery-erp-servletupload-phoneupload.md) | verified | high | 2026-11-07 |
| [ASP 上传点仅前端跳登录且保存名由 schyy/exid/idno/extend 表单字段拼接：空字节截断 + ../ 穿越把 .aspx 一句话写到站点根目录](web-generic-file-upload-asp-formfields-filename-nullbyte-traversal-aspx.md) | verified | high | 2026-11-22 |
| [ASP 中间马绕过 WAF 内容检测：字符码/十六进制双解码隐藏 FileSystemObject 写马](web-generic-file-upload-asp-stager-writer-obfuscated-webshell.md) | verified | high | 2026-11-15 |
| [ASP.NET MVC API 控制器未挂鉴权 Filter 的任意文件上传：Path.GetExtension 直拼 + GUID 命名 + JSON 回显路径，上传 aspx 被 IIS 当脚本解析](web-generic-file-upload-dotnet-mvc-api-unauth-aspx-guid-path.md) | verified | high | 2026-11-13 |
| [ASP.NET MVC 上传校验随配置为空而失效 + 仅校验 Referer：补 Referer 头上传 asmx 落 Web 目录 GetShell](web-generic-file-upload-dotnet-mvc-empty-extension-config-referer-bypass.md) | verified | medium | 2026-11-21 |
| [ASP.NET 双文件上传绕过图片校验：同时提交 aspx 木马与 jpg，只校验图片但两个文件都落盘 getshell](web-generic-file-upload-double-file-aspx-image-validation-bypass.md) | verified | high | 2026-11-15 |
| [ASP.NET 头像上传抓包改后缀：aspx 落地 Web 目录 GetShell（响应报路径错误仍可利用）](web-generic-file-upload-aspnet-avatar-extension-aspx-webshell.md) | verified | high | 2026-11-05 |
| [ASP.NET 测试上传页：文件名插 Windows 非法字符报错泄露物理路径与 SessionId 命名，再目录穿越出不可执行目录 GetShell](web-generic-file-upload-aspnet-test-upload-illegal-char-path-leak-traversal.md) | verified | medium | 2026-11-17 |
| [ASP.NET 统计模板上传：name 参数把 xlsx 后缀替换为 aspx，后台系统参数把导出模版路径改为 Web 根后落 aspx WebShell](web-generic-file-upload-stat-template-name-param-config-path-root-webshell.md) | verified | medium | 2026-11-16 |
| [ATutor 后台语言包导入上传 ZIP：PclZip 解压不校验包内文件，PHP 落入 content/import 直接执行（CVE-2019-12169）](web-generic-file-upload-atutor-language-import-zip-extract-webshell.md) | verified | high | 2026-12-13 |
| [baijiacms fetch_net_file_upload 远程下载任意后缀文件落 Web 目录：附件接口 op=fetch 绕过 file_upload 的扩展名白名单直接传 PHP](web-generic-file-upload-baijiacms-fetch-net-file-upload-arbitrary-extension.md) | verified | high | 2026-11-14 |
| [Base64 data URI 上传按 MIME 生成后缀：data:image/jsp 落盘 JSP WebShell](web-generic-file-upload-base64-data-uri-extension-jsp.md) | verified | high | 2026-11-05 |
| [BEEScms admin/upload.php 仅校验 $_FILES type：改 Content-Type 为 image/jpeg 上传 PHP 并保留扩展名](web-generic-file-upload-beescms-admin-upload-content-type-trust.md) | verified | high | 2026-11-16 |
| [BossCMS ueditor 附件上传白名单取自可配置 upload_extension：加入 .php 后经 code 分组校验落盘 getshell](web-generic-file-upload-bosscms-ueditor-upload-extension-code-php.md) | verified | high | 2026-11-13 |
| [BuildAdmin 模块市场安装包 info.ini 的 uid 路径穿越：解压目录可控导致任意目录写 PHP getshell](web-generic-file-upload-buildadmin-module-ini-uid-traversal.md) | verified | medium | 2026-11-11 |
| [BuilderEngine 3.5.0 未授权文件上传（Exploit-DB 40390）：主题插件目录下 jquery-file-upload 的 server/php 上传端直接收 files[]，响应 JSON 的 url 即 /files/ 下的 webshell 路径](web-generic-file-upload-buildengine-elfinder-jquery-file-upload-unauth-webshell.md) | verified | high | 2026-12-18 |
| [Car Rental Management System save_car 未授权上传：时间戳_原文件名直落 cars_img 目录 getshell](web-generic-file-upload-car-rental-save-car-unauth-upload-php.md) | verified | high | 2026-11-20 |
| [CCFlow/CCBPM 未授权文件上传：文件名按最后 / 截断、反斜杠穿越并上传 web.config 开启 aspx 解析 RCE](web-generic-file-upload-ccflow-iis-webconfig-aspx.md) | verified | high | 2026-11-05 |
| [Cisco Prime Infrastructure Health Monitor UploadServlet 未授权 tar 路径穿越写文件：头部 Destination-Dir/Primary-IP 驱动 TarArchive 解压，prime 权限落任意文件 RCE](web-generic-file-upload-cisco-prime-healthmonitor-uploadservlet-tarslip.md) | verified | high | 2026-12-16 |
| [ClassCMS 1.3 后台应用商店 downloadClass：url 直传远程 ZIP 下载解压到 /class/<classhash>/ 得 WebShell（无域名白名单）](web-generic-file-upload-classcms-13-downloadclass-unfiltered-url-zip.md) | verified | high | 2026-11-16 |
| [ClassCMS 后台应用下载任意远程拉取：parse_url/libcurl 多 @ 绕过域名白名单 + ZIP 解压落 WebShell](web-generic-file-upload-classcms-downloadclass-url-allowlist-zip-webshell.md) | verified | high | 2026-11-16 |
| [CMS 后台 Templates/Modules ZIP 安装只校验包内 info.php 存在：改 info.php 元数据后整包解压落 WebShell](web-generic-file-upload-cms-addon-info-php-zip-installer-rce.md) | verified | high | 2026-11-08 |
| [Content-Disposition 在 name 后插入空段（;;）让 WAF 判定没有 filename 而放行：后端仍解析到 filename=t3.jsp 落盘](web-generic-file-upload-content-disposition-empty-segment-filename-waf-miss.md) | verified | low | 2026-12-22 |
| [Content-Type 子类型决定落盘扩展名：filename 保持 .jpg、改 Content-Type 为 image/ashx 落成 .ashx webshell](web-generic-file-upload-content-type-subtype-extension-ashx.md) | verified | medium | 2026-11-17 |
| [Content-Type 子类型加引号绕过上传拦截：multipart/"form-data" 不被规则命中，Tomcat 仍按 multipart 解析](web-generic-file-upload-multipart-quoted-subtype-content-type-bypass.md) | verified | medium | 2026-11-14 |
| [Cookie 对象注入改 admin + .htaccess 解除 /tmp 403 + PNG 双文件竞态写持久 WebShell](web-generic-file-upload-cookie-admin-htaccess-png-race-webshell.md) | verified | high | 2026-11-06 |
| [CRM sendfile.jsp 保留原始后缀上传 JSP（文件名尾空格）直接落地 WebShell](web-generic-file-upload-crm-sendfile-jsp-preserve-suffix.md) | verified | high | 2026-11-05 |
| [CXF WebService uploadFileByUrl 抓取任意 URL 内容并按自定义 suffix 落盘：远程拉取式上传 getshell](web-generic-file-upload-cxf-webservice-uploadfilebyurl-suffix-webshell.md) | verified | high | 2026-11-08 |
| [DedeCMS 5.7 会员中心 select_images_post.php 上传：文件名用 %/?/* 拆开 php 后缀（payload_x.jpg.p%hp）躲过 uploadsafe 黑名单，过滤还原成 .php 后通过未锚定白名单，配 GD 重编码存活图片马 getshell](web-generic-file-upload-dedecms-select-images-post-split-php-suffix-gd-horse.md) | verified | high | 2026-12-21 |
| [DedeCMS 5.7 后台 file_manage_control.php fmdo=rename 伪全局变量可控：把已上传任意文件重命名为 .php getshell（CVE-2018-9134）](web-generic-file-upload-dedecms-v57-backend-rename-php-getshell.md) | verified | high | 2026-12-21 |
| [DedeCMS V6 后台文件管理器上传无扩展名/内容过滤：任意 .php 落盘直接得 WebShell](web-generic-file-upload-dedecms-v6-file-manager-unfiltered-php.md) | verified | high | 2026-11-16 |
| [DedeCMS 后台图集 album_add.php 解压 ZIP：GetMatchFiles 正则只要求文件名含 .jpg，1.jpg.php 解压落地 getshell（CVE-2019-8362）](web-generic-file-upload-dedecms-album-add-zip-double-extension.md) | verified | high | 2026-11-17 |
| [DedeCMS 后台弱口令 + 模板管理上传改名 .php：WAF 拦截危险函数时用 scandir/array_rand 随机读根目录文件](web-generic-file-upload-dedecms-template-rename-php-waf-fileread.md) | verified | medium | 2026-11-06 |
| [DedeCMS 文件管理器上传内容检测绕过：/*<?php ... ?>*/ 逃逸 preg_replace 注释过滤后仍执行 PHP](web-generic-file-upload-dedecms-content-check-comment-wrap-bypass.md) | verified | high | 2026-11-12 |
| [DedeCMS 文章图片上传 select_images_post.php 扩展校验只要求文件名含 .jpg：图片马以 1.jpg.php 落地 getshell](web-generic-file-upload-dedecms-select-images-post-double-extension.md) | verified | high | 2026-11-17 |
| [Django ImageField 只校验文件内容为图片、不校验后缀：上传「GIF 内容 + .html 后缀」文件，同源访问按 HTML 渲染执行存储型 XSS](web-generic-file-upload-django-imagefield-content-only-check-html-suffix-stored-xss.md) | verified | high | 2026-12-22 |
| [DocSys uploadDoc.do 的 path/name 未校验：目录穿越把文件写到 webapps 落地 jsp，新建文件写入接口同样可越界](web-generic-file-upload-docsys-uploaddoc-path-name-traversal-jsp.md) | verified | medium | 2026-11-08 |
| [DOCX 扫描器 ZIP 软链接 word/media→/ 配合 php://filter zlib.deflate：chdir 进软链接后读 flag.txt 并由 zlib_decode 还原](ctf-web-docx-zip-symlink-php-filter-zlib-flag-read.md) | verified | high | 2026-12-11 |
| [Dreamer CMS 主题包 ZipSlip：条目名 * 被替换为 / 绕过穿越检查，任意文件写并写 cron 反弹 Shell](web-generic-file-upload-dreamer-cms-theme-zip-wildcard-slash-traversal-rce.md) | verified | high | 2026-12-11 |
| [Drupal SA-CORE-2019-010：file_save_upload 未去除文件名首尾点，配合放开扩展名的模块上传 .htaccess/.user.ini](web-generic-file-upload-drupal-leading-trailing-dot-htaccess-userini.md) | verified | high | 2026-12-14 |
| [EarCMS 前台注册用户上传点 index-uplog.php 扩展名白名单混入 pack('H*','706870')：十六进制隐藏的 php 后缀直接上传 webshell 到 data/tmp](web-generic-file-upload-earcms-frontend-uplog-pack-hex-php-whitelist.md) | verified | high | 2026-12-15 |
| [EbuyCMS 后台插件 ZIP 安装：递归复制到站点根覆盖防护 .htaccess，解除脚本执行限制后访问包内 shell](web-generic-file-upload-ebuycms-weapp-zip-install-htaccess-overwrite.md) | verified | high | 2026-11-16 |
| [EIS 办公平台 bulkinsert_data.aspx 上传：取最后反斜杠后段、正斜杠绕过穿越写入 aspx getshell](web-generic-file-upload-eis-bulkinsert-aspx-filename-traversal.md) | verified | high | 2026-11-05 |
| [emlog 6.0 后台插件 ZIP 上传：emUnZip 只校验「同名文件夹+同名 PHP」存在即全量解压，content/plugins 落 PHP Webshell](web-generic-file-upload-emlog-admin-plugin-zip-same-name-php-webshell.md) | verified | high | 2026-12-09 |
| [EMLOG 后台模板 ZIP 上传只校验 header.php 存在，解压后 PHP 落 Web 目录执行](web-generic-file-upload-emlog-template-zip-header-php-rce.md) | verified | high | 2026-11-05 |
| [ExifTool DjVu ANTa 元数据 eval 注入 RCE（CVE-2021-22204）：反斜杠+换行绕过引号转义](web-generic-file-upload-exiftool-djvu-anta-eval-injection-cve-2021-22204.md) | verified | high | 2026-11-17 |
| [EyouCMS Uploadify preview 直读 php://input：data:image/php;base64 的 MIME 子类型被拼成 .php 后缀写入 preview/ getshell](web-generic-file-upload-eyoucms-uploadify-preview-data-uri-subtype-php.md) | verified | high | 2026-12-12 |
| [EyouCMS 后台 Ueditor downFileUpMd5 分片上传按 name 落盘：附件设置允许 php3 后写 PHP 文件 getshell（CNVD-2019-34335）](web-generic-file-upload-eyoucms-ueditor-downfileupmd5-php3.md) | verified | high | 2026-12-14 |
| [FAKA 发卡平台上传绕过：POST md5 参数拼路径、token 可自算、ThinkPHP buildSaveName 保留含点保存名写入 .php 图片马](web-generic-file-upload-faka-md5-path-buildsavename-php-image-shell.md) | verified | high | 2026-11-16 |
| [FastAdmin 前台分片上传 chunkid 拼接注入：合并时用未过滤 chunkid 拼路径写任意 PHP 文件 getshell（<1.2.0.20210401_beta）](web-generic-file-upload-fastadmin-chunkid-traversal-webshell.md) | verified | high | 2026-11-17 |
| [FastCMS 0.1.5 后台模板上传：原始文件名未过滤导致路径穿越任意文件写入](web-generic-file-upload-fastcms-template-upload-filename-traversal.md) | verified | medium | 2026-11-05 |
| [FCKeditor 2.4.3 PHP 连接器默认黑名单：multipart 文件名尾随空格使后缀校验失配，Windows 落盘去空格还原 .php 执行](web-generic-file-upload-fckeditor-connector-trailing-space-php.md) | verified | high | 2026-12-14 |
| [FeehiCMS 2.1.1 广告图片上传未校验扩展名：Yii2 saveAs 保留 php 后缀写入 Web 目录 RCE（CVE-2025-65657）](web-generic-file-upload-feehicms-ad-upload-saveas-rce.md) | verified | high | 2026-11-05 |
| [FineCMS 会员头像 base64 上传改后缀为 php：注册普通账号即可写 PHP WebShell](web-generic-file-upload-finecms-avatar-base64-php-webshell.md) | verified | high | 2026-11-05 |
| [FineVis 主题附件 metadata.name 路径穿越：三步链把上传内容写入 Web 根 getshell（FineVis 插件 2.7.1–2.9.0.2）](web-generic-file-upload-finevis-theme-attach-metadata-path-write.md) | verified | high | 2026-11-05 |
| [Flash swfupload 上传点抓不到流量也无回显路径：按业务角色建两个账号走审核流程，从主管审核页附件下载/另存为得到 WebShell 路径](web-generic-file-upload-flash-sfupload-no-path-review-attachment-download-leak.md) | verified | medium | 2026-12-17 |
| [GestioIP upload.cgi：file_name 参数决定落盘名，覆盖 CGI 自身为 Perl Webshell 执行命令](web-generic-file-upload-gestioip-upload-cgi-filename-overwrite-webshell.md) | verified | high | 2026-12-12 |
| [Go tar-utils 解压路径穿越覆盖 .env：outputPath 丢弃首段路径，篡改 JWT 密钥伪造管理员](web-generic-file-upload-go-tar-utils-slip-config-jwt-forgery.md) | verified | high | 2026-12-12 |
| [Gogs ≤0.14.1 LFS 跨仓库 OID 覆盖：上传不校验 SHA-256 导致供应链投毒（CVE-2026-25921）](web-generic-file-upload-gogs-lfs-oid-content-hash-cross-repo-overwrite.md) | verified | medium | 2026-11-05 |
| [GraphQL uploadPaste 任意文件写入：filename 直接拼 WEB_UPLOADDIR，../../../tmp/pwn 写出上传目录](web-generic-file-upload-graphql-uploadpaste-filename-traversal-write.md) | verified | high | 2026-11-08 |
| [Guns 后台 sysFileInfo/upload：fileBucket 目录穿越 + 原文件名后缀，把 .exe 写到任意目录（启动项持久化/钓鱼）](web-generic-file-upload-guns-sysfileinfo-filebucket-traversal-exe-write.md) | verified | medium | 2026-11-08 |
| [HkCms 上传「保存格式」savename 配置写死 .php 文件名：原始扩展名校验失效，改保存目录绕过 uploads/.htaccess](web-generic-file-upload-hkcms-savename-config-fixed-php.md) | verified | high | 2026-12-11 |
| [iCMS 7.0.13 后台 do_IO 路径穿越上传 ZIP + do_local_app 安装本地应用解压 getshell（CVE-2019-7160）](web-generic-file-upload-icms-do-io-local-app-zip-extract-getshell.md) | verified | high | 2026-12-18 |
| [ICPAS addmediadata.php / addmediadatapath.php：POST subpath/fullpath 控制上传目录，move_uploaded_file 任意路径写 PHP](web-generic-file-upload-icpas-addmediadata-fullpath-upload-arbitrary-write.md) | verified | high | 2026-11-10 |
| [ICPAS busyscreenshotpush.php：jsondata 的 imagecontent base64 解码后 file_put_contents，callee 控目录、imagename 需 a_b_c.php](web-generic-file-upload-icpas-busyscreenshotpush-base64-file-write.md) | verified | high | 2026-11-10 |
| [ICPAS php/addscenedata.php 未校验扩展名：upload 文件名拼入 ../images/scene/ 上传 PHP 直接执行](web-generic-file-upload-icpas-addscenedata-php-webshell.md) | verified | medium | 2026-11-07 |
| [ICPAS php/uploadjson.php filename 未过滤：fopen(dirname(dirname(__FILE__))\lan\filename) 路径穿越任意写 webshell](web-generic-file-upload-icpas-uploadjson-path-traversal-arbitrary-write.md) | verified | medium | 2026-11-07 |
| [ICPAS upload/my_parser.php 与 php/addupdatefiles.php 原始文件名直传：不校验扩展名写入 files/upload 目录 getshell](web-generic-file-upload-icpas-my-parser-addupdatefiles-php-webshell.md) | verified | medium | 2026-11-16 |
| [IIS SSI 扩展名上传绕过：黑名单漏掉 .shtml/.shtm/.stm，上传 <!--#include file="/web.config" --> 由 ServerSideIncludeModule 把 web.config（machineKey）include 进响应](web-generic-file-upload-iis-ssi-shtml-webconfig-read.md) | verified | high | 2026-12-20 |
| [IIS6 分号截断解析：test.asa;1.gif 以图片后缀上传后按 ASP 执行](web-generic-file-upload-iis6-semicolon-truncation-asp.md) | verified | medium | 2026-11-10 |
| [IIS6 目录名以 .asp 结尾：123.asp/12.jpg 目录内任意文件按 ASP 解析](web-generic-file-upload-iis6-directory-asp-name-parsing.md) | verified | medium | 2026-11-10 |
| [ImageIO.read 图片校验可被图片马绕过：保留原后缀上传 HTML 形成同源存储型 XSS](web-generic-file-upload-imageio-polyglot-arbitrary-extension.md) | verified | high | 2026-11-05 |
| [ImageMagick CVE-2022-44268：PNG tEXt 的 profile 关键字把任意本地文件内容写进转换后的图片](web-generic-file-upload-imagemagick-cve-2022-44268-png-text-profile-file-read.md) | verified | high | 2026-11-14 |
| [inxedu 上传接口 gok4：允许列表来自请求参数 fileType 且只排除精确 jsp，上传 images.jspx 落 Web 目录](web-generic-file-upload-inxedu-gok4-client-filetype-jspx.md) | verified | medium | 2026-11-12 |
| [iweboffice 自定义上传协议（DBSTEP）绕过 WAF：application/x-www-form-urlencoded 正文携带 JSP 与 base64 路径穿越](web-generic-file-upload-iweboffice-dbstep-custom-protocol-waf-bypass.md) | verified | medium | 2026-11-10 |
| [Java COS MultipartRequest 上传组件缓存目录落在 Web 目录：先落盘后校验删除的时间竞争，同请求追加超大第二个文件延长窗口抢访问中转 JSP](web-generic-file-upload-cos-multipartrequest-cache-dir-save-then-delete-race.md) | verified | medium | 2026-12-22 |
| [Java 上传后缀校验的代码级绕过：fileName.indexOf('.') 取首个点使 1.jpg.jsp 过黑名单；equals 区分大小写使 1.jSP 过黑名单；path 参数可控改落盘目录；客户端原名直落致解析漏洞](web-generic-file-upload-java-suffix-check-firstdot-equals-case-bypass.md) | verified | medium | 2026-12-22 |
| [jeeWMS CgformTemplateController 用 templateCode 控制解压目标目录导致 Zip Slip 写 JSPX](web-generic-file-upload-jeewms-cgformtemplate-zipslip-templatecode.md) | verified | high | 2026-11-05 |
| [jeeWMS CgUploadController 任意扩展名上传配合三种路径回显写 JSPX WebShell](web-generic-file-upload-jeewms-cgupload-extension-upload.md) | verified | high | 2026-11-05 |
| [jeeWMS TokenController saveImage 的 fileAddr 路径穿越导致 PUT 任意文件写与 JSPX RCE](web-generic-file-upload-jeewms-tokencontroller-saveimage-traversal.md) | verified | high | 2026-11-05 |
| [jQuery-File-Upload <= 9.x PHP 端默认用 Imagick::pingImage 校验上传图片：上传即在未授权端点触发 ImageMagick/Ghostscript 解析链 RCE（修复为 image_library=0 走 GD）](web-generic-file-upload-jquery-file-upload-uploadhandler-imagick-pingimage-rce.md) | verified | medium | 2026-12-20 |
| [jQuery-File-Upload 未授权任意文件上传（CVE-2018-9206）：脚本执行防护依赖 .htaccess，Apache AllowOverride 关闭或 Nginx 下失效即 RCE](web-generic-file-upload-jquery-file-upload-htaccess-guard-invalid-unauth-upload.md) | verified | high | 2026-12-18 |
| [JSP jsp:setProperty 属性引号逃逸：name 属性里的 \" 闭合 findAttribute 字符串并注入 Runtime.exec](web-generic-file-upload-jsp-setproperty-attribute-quote-escape.md) | verified | medium | 2026-11-10 |
| [JSP jsp:useBean 标签注入：id 属性注入语句 + jsp:setProperty 闭合注释，纯标签反射链执行 Runtime.exec](web-generic-file-upload-jsp-usebean-tag-reflection-injection.md) | verified | medium | 2026-11-10 |
| [JSP 上传接口的 uploadPath 由前端传参决定、后缀完全不校验，只做「时间戳+随机数」重命名：把 uploadPath 指到已知可写可访问目录即可落地脚本](web-generic-file-upload-jsp-uploadpath-param-any-extension-timestamp-rename.md) | verified | medium | 2026-11-08 |
| [JSP 单/双/三编码绕过 WAF：BOM、XML encoding 与 pageEncoding 分层解码，WAF 看到乱码而容器解出可执行 JSP](web-generic-file-upload-jsp-multi-encoding-pageencoding-waf-bypass.md) | verified | medium | 2026-11-10 |
| [JSP 图片头内容校验绕过：真实图片二进制头附加到 JSP 马并用注释包裹，避免 Jasper UTF-8 编译失败](web-generic-file-upload-jsp-image-header-comment-compile-bypass.md) | verified | medium | 2026-11-17 |
| [JSP/Java Unicode 转义绕过 WAF：Runtime 与多重 u（\uuuu0074）在词法分析前还原关键字](web-generic-file-upload-jsp-java-unicode-escape-waf-bypass.md) | verified | high | 2026-11-10 |
| [JSPGOU 单店版后台「界面 → 资源管理 → 资源列表」上传文件无限制：管理员可上传任意文件（含 JSP）到站点目录 getshell](web-generic-file-upload-jspgou-admin-resource-manager-upload-webshell.md) | verified | medium | 2026-12-17 |
| [JSPX 自定义命名空间前缀绕过 JSP 标记检测：把 <jsp:scriptlet> 写成 <hi:scriptlet> 绑定 JSP/Page 命名空间，上传 .jspx 后容器照常执行](web-generic-file-upload-jspx-custom-namespace-prefix-scriptlet-waf-bypass.md) | verified | high | 2026-11-15 |
| [JSPX/XML 语法绕过 WAF：不存在的标签/PI、CDATA 与数字实体把 Runtime.exec 拆散](web-generic-file-upload-jspx-xml-pi-entity-cdata-waf-bypass.md) | verified | medium | 2026-11-10 |
| [jspxcms 后台文件管理压缩包上传自动解压 + zip 条目目录穿越把 war 写入 Tomcat webapps 自动部署 getshell](web-generic-file-upload-jspxcms-filemanager-zip-slip-war-webapps-getshell.md) | verified | medium | 2026-11-15 |
| [JuCheap APPController uploadAttachment 未授权 Base64 上传任意后缀：FileFormat 写 aspx 直接 getshell](web-generic-file-upload-jucheap-app-uploadattachment-base64-aspx.md) | verified | high | 2026-11-07 |
| [JuCheap APPController VideoUpLoad 未授权上传：原始文件名后缀直存 UpLoad\EventVideo，仅限制 2MB](web-generic-file-upload-jucheap-app-videoupload-original-extension.md) | verified | medium | 2026-11-07 |
| [JuCheap NewsManage/UploadNewsImg 经 IgnoreRightFilter 匿名上传：原始后缀直存 UpLoad\News 返回 aspx 地址](web-generic-file-upload-jucheap-newsmanage-uploadnewsimg-aspx.md) | verified | high | 2026-11-07 |
| [Keras get_file PATH_MAX 符号链接链绕过 filter_safe_paths：恶意 tar 解压写到缓存目录之外（CVE-2025-12638）](web-generic-file-upload-keras-pathmax-symlink-chain-traversal.md) | verified | high | 2026-11-06 |
| [Keras get_file tar 解压 filter_safe_paths 检查顺序缺陷：符号链接条目绕过过滤逃逸解压目录](web-generic-file-upload-keras-tar-filter-symlink-check-order-bypass.md) | verified | high | 2026-11-06 |
| [KindEditor upload_json.php 的 dir=file 上传点放行 HTML：同源落盘导致存储型 XSS](web-generic-file-upload-kindeditor-dir-file-html-stored-xss.md) | verified | low | 2026-11-16 |
| [Langflow /api/v2/files 文件名路径穿越导致任意文件写入与 RCE（CVE-2026-5027）](web-generic-file-upload-langflow-v2-filename-traversal-arbitrary-write.md) | verified | high | 2026-11-05 |
| [Laravel 未鉴权图片上传接口扩展名零校验：原始后缀落盘 public 目录写入 PHP WebShell](web-generic-file-upload-laravel-unauth-uploadphoto-extension-webshell.md) | verified | high | 2026-11-05 |
| [less 分页器选项文件与插件加载 RCE：上传 @选项文件与恶意 .so，让 less 执行 --plugin 的 onload 加载任意命令](web-generic-file-upload-less-options-file-plugin-rce.md) | verified | medium | 2026-12-13 |
| [LightCMS 1.3.5 后台 NEditor catchImage 远程抓取并按 URL 后缀落盘：file:// 任意文件读取与写 PHP 木马 getshell](web-generic-file-upload-lightcms-neditor-catchimage-remote-download-extension-webshell.md) | verified | high | 2026-11-17 |
| [Likeshop ≤2.5.7.20210311 未授权上传：/api/file/formimage 免登录经 FileServer 存储引擎落地 PHP webshell（CVE-2024-0352）](web-generic-file-upload-likeshop-formimage-unauth-extensionless-php-webshell.md) | verified | high | 2026-11-12 |
| [ljcms OA Popup 上传接口保留原后缀任意文件上传：/oa.php?c=Popup&a=upload 直接落 PHP 到 data/attachment](web-generic-file-upload-ljcms-oa-popup-upload-php-webshell.md) | verified | high | 2026-11-17 |
| [LuckMall 商城后台图片管理上传无后缀校验，文件名截断重组后仍以原 php 扩展落盘可执行](web-generic-file-upload-luckmall-admin-image-upload-no-extension-php.md) | verified | high | 2026-11-16 |
| [LyLme Spage MIME 信任上传 + 后台更新 copy/zipExtract：任意压缩包解压到站点根 getshell](web-generic-file-upload-lylme-update-zip-extract-rce.md) | verified | high | 2026-11-11 |
| [LyLme Spage 后台更新 copy()+zipExtract 用 data:// 伪协议投递内存 ZIP：无需上传点解压到站点根 GetShell（CVE-2023-45952）](web-generic-file-upload-lylme-update-data-wrapper-zip-rce.md) | verified | high | 2026-11-13 |
| [Magika 文件类型检测的短样本回退：≤16 字节判为 TXT 绕过扩展名黑名单，配合绝对路径/穿越上传覆盖状态文件](web-generic-file-upload-magika-short-bytes-txt-bypass-absolute-path.md) | verified | medium | 2026-12-13 |
| [MAKU 低代码平台 /sys/file/upload 无后缀校验任意文件上传导致 HTML 存储型 XSS](web-generic-file-upload-maku-lowcode-no-extension-html-xss.md) | verified | high | 2026-11-05 |
| [MCMS UEditor 前台 jsonConfig 覆盖上传配置：imageAllowFiles 加入 jspx 上传哥斯拉马 getshell](web-generic-file-upload-mcms-ueditor-jsonconfig-allowfiles-jspx-rce.md) | verified | high | 2026-11-15 |
| [MCMS v5.4.1 后台 uploadTemplate 压缩包上传：添加图片魔数绕过 AOP 的 zip 内后缀检查 + 改写 jsp 文件头绕过 Controller 二次类型检查](web-generic-file-upload-mcms-uploadtemplate-zip-magic-header-jsp.md) | verified | medium | 2026-11-09 |
| [MCMS 最新版 unZip 压缩包路径穿越：上传 war 后自解压到 Tomcat webapps 部署 JSP 马](web-generic-file-upload-mcms-unzip-war-zip-slip-webapps.md) | verified | high | 2026-11-15 |
| [MES 上传接口信任 uploadFileName：任意后缀 + 目录穿越写入 JSP（uploadImages/uploadFile）](web-generic-file-upload-mes-uploadfilename-arbitrary-jsp.md) | verified | high | 2026-11-05 |
| [MetaCRM 前台 sendsms.jsp / mobileupload.jsp 上传 JSP WebShell（Upload 类 UUID+原始后缀）](web-generic-file-upload-crm-sendsms-mobileupload-jsp.md) | verified | high | 2026-11-07 |
| [MetaCRM 后台 softlogo/upload.jsp 无后缀过滤上传 JSP WebShell（绕过全局黑名单）](web-generic-file-upload-crm-softlogo-jsp-no-filter.md) | verified | high | 2026-11-07 |
| [Metasploit Framework ZIP 导入 CVE-2019-5624：Rubyzip 路径遍历（File.join(zip_tmp, e.name) + data.extract(e, target)）以 root 写 cron 反弹 shell RCE](web-generic-file-upload-metasploit-zip-import-rubyzip-traversal-cron-rce.md) | verified | high | 2026-12-16 |
| [MetInfo 5.0.4 uploadify.php 任意文件上传：met_admin_table 参数注入绕过管理员校验 + met_file_format 追加 php 后缀 getshell](web-generic-file-upload-metinfo-uploadify-met-admin-table-injection-php.md) | verified | high | 2026-12-13 |
| [MetInfo 6.1.3 后台备份恢复 getshell：uploadify.php zip 非 sql 校验失效残留含 PHP 的压缩包 + dounzip_upload file=../ 跨目录解压到 Web 目录](web-generic-file-upload-metinfo-databack-zip-validation-dounzip-traversal.md) | verified | high | 2026-12-17 |
| [MetInfo <= 6.2.0 前台任意文件上传：savepath/is_rename 参数可控 + Windows PHP<=5.3 iconv(utf-8→GBK) 截断路径写 PHP 木马](web-generic-file-upload-metinfo-62-iconv-truncate-savepath-upload.md) | verified | high | 2026-12-15 |
| [MIME 嗅探 XSS（text/plain 仍被嗅探）：老旧 IE 忽略 Content-Type 把上传图片内容里的 <script> 当 HTML 执行](web-generic-file-upload-mime-sniffing-text-plain-ie-html-xss.md) | verified | low | 2026-12-17 |
| [Monitorr 1.7.6m CVE-2024-0713：/assets/php/upload.php 仅 getimagesize 校验，JPEG 尾附 PHP 以 .php 后缀上传 getshell](web-generic-file-upload-monitorr-cve-2024-0713-getimagesize-php-polyglot.md) | verified | high | 2026-11-12 |
| [Monsta FTP 未授权 downloadFile 从攻击者 FTP 下载并写入任意 localPath 落地 webshell](web-generic-file-upload-monsta-ftp-unauth-download-write.md) | verified | medium | 2026-11-05 |
| [Monstra CMS 3.0.4 文件管理器黑名单漏 php7/pht：结合 Apache FilesMatch 多后缀解析在 Linux 环境 getshell，Windows AddType 环境不成立](web-generic-file-upload-monstra-cve-2020-13384-php7-pht-apache-filesmatch.md) | verified | high | 2026-11-22 |
| [move_uploaded_file 归一化尾部 /. 与 \\.，配合数组文件名绕过白名单](web-generic-file-upload-move-uploaded-file-trailing-dot.md) | verified | high | 2026-11-05 |
| [MRCMS 文件管理仅拦 jsp 后缀且不校验路径：jspf/jspx 写马 + 目录穿越拿 webshell](web-generic-file-upload-mrcms-file-manager-jspf-traversal-webshell.md) | verified | high | 2026-12-13 |
| [multipart boundary 头体不一致绕过 WAF：Content-Type 声明的 boundary 与正文分隔符不同，WAF 判数据无意义而 IIS6/ASP 仍解析](web-generic-file-upload-boundary-header-body-mismatch-waf-bypass.md) | verified | low | 2026-12-22 |
| [multipart filename 与 filePath 参数文件名不一致：WAF 校验 filename=1.txt，后端按 ?filePath=1.jsp 落盘 JSP](web-generic-file-upload-filename-filepath-parameter-mismatch.md) | verified | medium | 2026-11-10 |
| [multipart filename 内嵌换行 + chunked 传输：WAF 后缀检测失效，后端归一化后落盘 .php](web-generic-file-upload-filename-newline-chunked-suffix-waf-bypass.md) | verified | medium | 2026-11-17 |
| [multipart filename 引号宽容解析差异：Tomcat/PHP 能解析无引号、缺右引号、单引号的 filename，WAF 按标准双引号取不到文件名就放行](web-generic-file-upload-multipart-filename-quote-compat-waf-parser-differential.md) | verified | medium | 2026-12-22 |
| [multipart filename 路径穿越：PUT /file_upload 写任意路径并植入 SSH authorized_keys](web-generic-file-upload-multipart-filename-traversal-ssh-key.md) | verified | high | 2026-11-05 |
| [multipart 一次提交多个文件：WAF 只检查第一个文件 part，把恶意文件放到后面的文件 PART（合法文件打头）即可绕过后缀/内容检测](web-generic-file-upload-multipart-multiple-files-waf-first-part-only.md) | verified | medium | 2026-12-22 |
| [Multipart 同一 part 重复 Content-Disposition/filename 绕过 WAF 后缀检测：WAF 取 .txt、后端落 .aspx](web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass.md) | verified | medium | 2026-11-08 |
| [multipart 把 filename 挪出 Content-Disposition 行、单起一行放在 Content-Type 之后：WAF 取不到文件名，IIS6/ASP 仍按 shell.asp 落盘](web-generic-file-upload-filename-after-content-type-line-waf-bypass.md) | verified | medium | 2026-12-22 |
| [MuYuCMS 后台 editor upload_file：path 参数直拼上传目录，改包成 template/../ 把 PHP 文件传出模板目录](web-generic-file-upload-muyucms-editor-upload-file-path-traversal.md) | verified | medium | 2026-11-16 |
| [MuYuCMS 后台插件与模板管理 ZIP 上传：解压后不检测包内文件，ss.php 落到 addons 与 template 目录直接执行](web-generic-file-upload-muyucms-plugin-template-zip-unzip-webshell.md) | verified | high | 2026-11-16 |
| [MyBB 后台主题样式表 XML 导入不校验文件名长度：MySQL varchar(30) 截断把 `<26字符>.php.css` 存成 `<26字符>.php` 绕过 .css 后缀检查，生成样式表文件即在 cache 目录落地 PHP shell（<= 1.8.20）](web-generic-file-upload-mybb-theme-stylesheet-import-filename-truncation-php-write.md) | verified | medium | 2026-12-15 |
| [MyuCMS 后台 Forum.php doUploadPic 任意文件上传：FileName 直入 move 无后缀校验，uploads 落地 PHP getshell](web-generic-file-upload-myucms-forum-douploadpic-any-file.md) | verified | high | 2026-12-14 |
| [NewBeeMall /;/admin/upload/file 未校验后缀上传 JSP：分号绕过后台鉴权后任意文件落 Web 根](web-generic-file-upload-newbeemall-admin-upload-jsp.md) | verified | medium | 2026-11-05 |
| [Nginx 文件名解析漏洞（CVE-2013-4547）：URI 未编码空格 + 空字节让 1.jpg[空格][0x00].php 以 PHP 执行](web-generic-file-upload-nginx-unencoded-space-null-parse.md) | verified | high | 2026-11-18 |
| [NginxWebUI addOver Zip Slip：hutool ZipUtil 不校验条目 ../ + hasDir 重名检查用 id/未用目录绕过](web-generic-file-upload-nginxwebui-addover-zipslip-hasdir-bypass.md) | verified | high | 2026-11-10 |
| [NginxWebUI 后台任意文件上传 + addOver 任意解压目录：把 authorized_keys 解压进 ~/.ssh 获得 SSH 登录](web-generic-file-upload-nginxwebui-addover-arbitrary-unzip-ssh-key.md) | verified | high | 2026-11-10 |
| [Niushop B2C photoalbumupload 前台未授权任意后缀上传：扩展名取自原文件名 $ext，仅查文件头，图片头拼 PHP 代码 getshell](web-generic-file-upload-niushop-photoalbumupload-extension-control-image-header-getshell.md) | verified | high | 2026-12-18 |
| [NocoDB 附件上传不限 MIME + 三个下载路由零守卫：任意类型文件公开可读与跨用户 IDOR](web-generic-file-upload-nocodb-attachment-unauth-download-idor.md) | verified | high | 2026-11-05 |
| [node-tar hardlink linkpath 未做边界校验：解压目录内文件名绑定外部 inode 导致任意文件读写（CVE-2026-24842）](web-generic-file-upload-node-tar-hardlink-linkpath-traversal.md) | verified | high | 2026-11-05 |
| [OA JSF 上传：getFieldName 拼入保存名 + 原始文件名后缀可控，路径穿越写 JSP](web-generic-file-upload-oa-jsf-transferdata-attachfile-getfieldname-traversal.md) | verified | high | 2026-11-05 |
| [OA visual_add.jsp 表单上传 getshell：全局过滤器只黑名单 jsp/jspx，Windows 尾空格落成 .jsp，mappingAddress 目录列举找回时间戳随机文件名](web-generic-file-upload-oa-visual-add-form-upload-directory-listing-getshell.md) | verified | high | 2026-11-18 |
| [OA 三处上传：原始文件名/后缀可控 + skey 伪造写入 JSP（filecase/netdisk/notice）](web-generic-file-upload-oa-skey-filecase-netdisk-notice.md) | verified | high | 2026-11-05 |
| [OKlite 2.0 后台在线升级：ZIP 更新包解压后 update_load 把未匹配文件移到站点根目录，包内 PHP 木马落 Web 根 getshell](web-generic-file-upload-oklite-update-zip-unmatched-move-root-webshell.md) | verified | high | 2026-11-21 |
| [OpenSNS 后台主题安装上传 zip 解压到 /Theme/ getshell：含 PHP 的主题包直接落盘执行](web-generic-file-upload-opensns-admin-theme-zip-upload-webshell.md) | verified | medium | 2026-11-17 |
| [OTA 升级包脚本注入：上传篡改 check.sh/ota.sh 的更新包，发布即执行 RCE](web-generic-file-upload-ota-package-script-injection-rce.md) | verified | high | 2026-11-07 |
| [OurPHP V3.0.0 ourphp_filebox.php 任意文件写入：后缀黑名单漏 .user.ini，auto_prepend_file 包含图片马 getshell（CNVD-2021-18284）](web-generic-file-upload-ourphp-user-ini-blacklist-cnvd-2021-18284.md) | verified | high | 2026-11-14 |
| [PB-CMS v2.0 后台 uploadForEditor 保留原后缀无白名单上传，落 /u/** 静态目录传 HTML 形成同源存储型 XSS](web-generic-file-upload-pbcms-uploadforeditor-html-stored-xss.md) | verified | high | 2026-12-10 |
| [PerfreeBlog /user/uploadImg 后缀取首个点后内容 + UUID 直拼：filename 以 . 开头注入 ../ 目录穿越，上传 HTML 致同源存储型 XSS](web-generic-file-upload-perfreeblog-uploadimg-firstdot-traversal-html-xss.md) | verified | high | 2026-12-11 |
| [PHP CGI/FastCGI pathinfo 解析：1.jpg/.php 让图片文件按 PHP 执行](web-generic-file-upload-php-cgi-pathinfo-jpg-php-parsing.md) | verified | medium | 2026-11-10 |
| [PHP rfc1867 Content-Disposition 解析差异：无引号 filename 遇 ; 截断、重复 filename 后值覆盖、引号内反斜杠被吞](web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass.md) | verified | medium | 2026-11-15 |
| [PHP rfc1867 multipart filename 空字节截断：PHP 落盘 shell.php，WAF 可能仍看到 .jpg 尾缀](web-generic-file-upload-php-multipart-filename-null-byte-truncation-waf-bypass.md) | verified | medium | 2026-11-15 |
| [PHP UploadFile 魔术方法 __set 只认 config 已有键：业务写 $upload->exts 被静默丢弃（正确键 allowExts），白名单为空导致任意文件上传](web-generic-file-upload-php-uploadfile-exts-allowexts-set-ignored.md) | verified | high | 2026-11-11 |
| [PHP 上传 multipart filename 按最后一个 / 或 \ 取末段（前向截断）：WAF 后缀判定与实际落盘名不一致](web-generic-file-upload-php-multipart-filename-separator-truncation-waf-bypass.md) | verified | medium | 2026-11-15 |
| [PHP 上传三重校验绕过：`#!/usr/bin/php` shebang 让 fileinfo/mime_content_type 判为 text/x-php（过「必须是 PHP」门且不以 `<?` 开头），文件名 `.php` 后加空格/TAB 使精确后缀比较失配、保存时 trim 还原 `.php`](web-generic-file-upload-php-shebang-mime-content-type-extension-trailing-space-trim.md) | verified | high | 2026-12-21 |
| [PHP 上传接口 MD5 签名校验：硬编码 token 导致签名可伪造 + notify 回调外带上传路径](web-generic-file-upload-php-md5-sign-hardcoded-token-notify-path.md) | verified | high | 2026-11-11 |
| [PHP 上传白名单的代码层剔除失效：foreach(['php','html','htm','js'] as $vo) unset($ext_limit[$vo]) 把值当键，对索引数组删不掉任何元素 → 后台把 php 加回允许类型仍可上传 .php getshell](web-generic-file-upload-php-unset-indexed-array-ext-removal-bypass.md) | verified | high | 2026-12-21 |
| [PHP 商城后台主题包上传：.php 被扩展名黑名单拦截，_html_ 模板 .html 内嵌 PHP 经模板渲染执行](web-generic-file-upload-php-mall-theme-zip-html-template-php-rce.md) | verified | high | 2026-12-10 |
| [PHP 商城后台支付插件 ZIP 上传：校验中 class_exists('\payment\name') 触发自动加载，写入即执行](web-generic-file-upload-payment-plugin-class-exists-autoload-rce.md) | verified | high | 2026-12-10 |
| [PHP 商城头像上传白名单判断 in_array($ext,$allow_ext)==false && !isset($is_h5) 依赖未初始化变量：global.php 的 $$key 全局变量注册让 GET/POST 带 is_h5=0 即可短路扩展名白名单并跳过 is_h5==1 的 H5 base64 分支，分片合并按上传文件名后缀落盘 .php getshell](web-generic-file-upload-global-var-register-is-h5-extension-whitelist-bypass.md) | verified | high | 2026-12-21 |
| [PHP 空字节截断上传保存路径：GET 解码 %00 或 POST 注入原始 NUL](web-generic-file-upload-null-byte-path-truncation.md) | verified | medium | 2026-11-05 |
| [PHPCMS 9.6 前台注册 editor 字段触发远程图片本地化：img src「xxx?.php#.jpg」骗过扩展名正则并被 # 截断，copy 落盘 .php webshell](web-generic-file-upload-phpcms9-member-register-editor-remote-copy-php.md) | verified | high | 2026-11-14 |
| [PHPOK 4.8.338 后台附件分类自定义「支持的附件类型」为 php：内容缩略图上传 PHP 文件落 res/ 目录直接执行](web-generic-file-upload-phpok-attachment-category-php-type.md) | verified | high | 2026-12-14 |
| [PicHome 头像上传只校验 $_FILES['type']：改 Content-Type 上传 .php，落地名 md5(uid) 可预测直接解析（CVE-2024-24393）](web-generic-file-upload-pichome-avatar-uploading-mime-trust-md5uid-path.md) | verified | high | 2026-12-10 |
| [PigCMS action_flashUpload 未授权上传：Content-Type 伪装 flash、后缀取自文件名即可落地 .php](web-generic-file-upload-pigcms-flashupload-content-type-filename-php.md) | verified | high | 2026-11-16 |
| [pluck CMS 4.7.16 后台主题 ZIP 上传执行 info.php 写 Webshell（CVE-2022-26965）](web-generic-file-upload-pluck-cve-2022-26965-theme-zip-info-php-rce.md) | verified | high | 2026-11-05 |
| [pluck CMS 4.7.18 后台「安装模块」上传 ZIP：任意 PHP 被解压到 data/modules/<包名>/ 直接访问 getshell（入口为 GitLab 泄露 pass.php 哈希破解）](web-generic-file-upload-pluck-installmodule-zip-webshell.md) | verified | high | 2026-12-10 |
| [PNG 头 + MPEG-TS 拼接 polyglot 伪装图片绕过上传校验并盗用 OSS 视频流量](web-generic-file-upload-png-ts-polyglot-oss-video-freeride.md) | verified | medium | 2026-11-07 |
| [PowerCreator CMS 三处未授权上传 Handler：UploadResourcePic/uploadCoursePic/UploadLogo 任意文件上传 getshell](web-generic-file-upload-powercreator-three-ashx-unauth-upload.md) | verified | high | 2026-11-20 |
| [RDM 系统 UploadServlet /upload/ 未授权上传：dir/name 走 Base64 却只查 ".."，JSP 写入 repository 子目录 getshell](web-generic-file-upload-rdm-uploadservlet-base64-dir-name-jsp-webshell.md) | verified | high | 2026-12-12 |
| [RootHub CommonController 上传：customPath 未校验导致任意目录写入且不限制文件后缀](web-generic-file-upload-roothub-custompath-traversal-no-extension.md) | verified | medium | 2026-11-05 |
| [Ruby CVE-2018-6914：Tempfile.new 的名称前缀不清理 ../，上传文件名 base64 解码后作前缀穿越目录写 app/views 等任意目录](web-generic-file-upload-ruby-cve-2018-6914-tempfile-prefix-traversal-rce.md) | verified | high | 2026-12-20 |
| [Rubyzip 路径遍历：Entry#extract 传入 dest_path 时跳过 name_safe? 校验，且 `Pathname#+` 把 `../` 规范化掉 → 任意文件写入（Rails 写 config/initializers/*.rb 重启后 RCE）](web-generic-file-upload-rubyzip-entry-extract-dest-path-pathname-traversal.md) | verified | high | 2026-12-16 |
| [save_name 保存名可控 + pathinfo 后缀黑名单：文件名尾空格使扩展名不匹配，Windows 落盘去空格还原 .php](web-generic-file-upload-save-name-pathinfo-trailing-space.md) | verified | high | 2026-12-14 |
| [save_name 可控 + move_uploaded_file() 目标路径空字节截断（CVE-2015-2348）：pathinfo 看到 .jpg，落盘截成 a.php](web-generic-file-upload-cve-2015-2348-move-uploaded-file-null-byte.md) | verified | high | 2026-12-21 |
| [shishuocms 后台照片上传只校验 getContentType：原始文件名任意后缀写入 Tomcat bin，可覆盖启动脚本（原文未实演 RCE）](web-generic-file-upload-shishuocms-getcontenttype-original-filename-tomcat-bin.md) | verified | medium | 2026-12-11 |
| [SiteServer ajaxOtherService SiteTemplateDownload 未授权远程模板下载：DES 加密 downloadUrl + 字符替换，zip 解压 SiteFiles/SiteTemplates 落 aspx](web-generic-file-upload-siteserver-ajaxotherservice-template-download-aspx.md) | verified | high | 2026-11-17 |
| [SiteServer CMS 后台站点模板导入 zip：解压后 aspx 落在 SiteFiles/SiteTemplates 可直接执行 GetShell](web-generic-file-upload-siteserver-template-zip-aspx.md) | verified | medium | 2026-11-17 |
| [Spring Boot 前台文件上传路径穿越覆盖 FreeMarker error.ftl：访问不存在路由触发 404 错误模板渲染 RCE](web-generic-file-upload-springboot-freemarker-error-template-overwrite-rce.md) | verified | high | 2026-12-10 |
| [Spring MVC 上传接口 UUID 重命名但保留原始后缀：跳过扩展名校验的 JSP 任意文件上传](web-generic-file-upload-spring-uuid-preserve-original-extension.md) | verified | medium | 2026-11-05 |
| [Spring 上传接口 tempPath + getOriginalFilename 直接拼接：../ 穿越写 JSP 到 Tomcat webapps getshell](web-generic-file-upload-spring-temppath-original-filename-traversal-jsp.md) | verified | high | 2026-11-05 |
| [Spring 上传接口把 getOriginalFilename 拼到 catalina.home/webapps/ROOT：无后缀校验直接落 JSP webshell](web-generic-file-upload-catalina-webapps-root-original-filename-jsp.md) | verified | high | 2026-11-07 |
| [Spring 平台上传接口 projectKey 目录参数可 ../ 穿越：结合报错泄漏真实路径把 JSP webshell 写入 ROOT](web-generic-file-upload-projectkey-path-traversal-jsp-webshell.md) | verified | high | 2026-11-16 |
| [Struts2 上传 Action FileUpload!save.do 无鉴权且不校验后缀：绕过 uploadify 前端白名单直传 JSP WebShell，appType 仅决定目录，响应回显 id 与相对路径](web-generic-file-upload-struts2-fileupload-action-unauth-any-suffix-jsp.md) | verified | high | 2026-12-21 |
| [SWF 活动内容上传导致同源存储型 XSS（CVE-2017-5494）：低权限用户在头像/评论处上传自造 SWF，被站点 Flash 播放器加载时 getURL("javascript:alert(1)") 执行](web-generic-file-upload-swf-active-content-upload-stored-xss.md) | verified | medium | 2026-12-22 |
| [swfupload 示例脚本未鉴权：ajax.php 的 src 参数任意文件删除 + upload.php 不限扩展名上传 php webshell](web-generic-file-upload-swfupload-ajax-src-unlink-upload-php.md) | verified | high | 2026-11-20 |
| [TestLink 关键字导入 importType 未校验：认证用户控制 move_uploaded_file 的保存路径/扩展名，落盘 PHP webshell 执行命令](web-generic-file-upload-testlink-keywords-importtype-webshell.md) | verified | medium | 2026-12-13 |
| [ThinkCMFX 前台 Ueditor 任意文件上传：upload_setting 各类型配置为数组被直接传入 explode 返回 null，checkExt 空白名单直接放行 php 后缀](web-generic-file-upload-thinkcmfx-ueditor-uploadsetting-null-exts-checkext-bypass.md) | verified | high | 2026-12-14 |
| [ThinkPHP 上传接口仅以数据库 Secret_key 参数认证：管理员默认 key 硬编码导致未授权任意文件上传](web-generic-file-upload-hardcoded-secret-key-unauth.md) | verified | medium | 2026-12-10 |
| [ThinkPHP 平台 remote-upgrade 路由组 upload 未授权任意文件上传：无扩展名白名单，md5 重命名后落 Web 目录](web-generic-file-upload-thinkphp-remote-upgrade-unauth-no-extension-whitelist.md) | verified | high | 2026-12-12 |
| [ThinkPHP5 get_image 上传不校验扩展名与内容并回显路径：任意 PHP 文件落到 public/uploads 直接执行](web-generic-file-upload-thinkphp-get-image-no-check-uploads-php.md) | verified | high | 2026-11-15 |
| [ThinkPHP5 后台未授权 ZIP 上传 + Update/unzip 任意解压：压缩包内 public/shell.php 落 Web 根 RCE](web-generic-file-upload-thinkphp-admin-upload-unzip-webshell.md) | verified | high | 2026-11-05 |
| [ThinkPHP5 微盘后台 Setup::editconf 任意文件上传：pic_<id> 文件直接 move 到 public/uploads，无后缀校验 getshell](web-generic-file-upload-thinkphp5-admin-setup-editconf-no-extension-filter.md) | verified | high | 2026-11-21 |
| [Tmall_demo 前台头像上传 UUID 重命名保留客户端后缀：JSP 哥斯拉马写入 Web 目录并解析](web-generic-file-upload-tmall-avatar-uuid-extension-jsp-getshell.md) | verified | high | 2026-11-07 |
| [Traccar 5.9 后台路径穿越任意文件写：覆盖 templates/full/passwordReset.vm，触发密码重置渲染 Velocity 载荷 RCE](web-generic-file-upload-traccar-path-traversal-template-overwrite-rce.md) | verified | high | 2026-11-13 |
| [UCMS 后台文件管理编辑器任意文件写入 getshell：sadmin/fileedit 的 dir/file 只查 “..”，扩展名白名单含 php](web-generic-file-upload-ucms-admin-fileedit-arbitrary-write-php.md) | verified | high | 2026-12-14 |
| [UEditor .NET catchimage source[] 抓取远端文件落 upload 目录：source 后缀可控写入 aspx webshell](web-generic-file-upload-ueditor-net-catchimage-source-remote-write-aspx.md) | verified | medium | 2026-11-08 |
| [UEditor .NET controller.ashx uploadfile 只校验 ContentType：改后缀上传 aspx webshell](web-generic-file-upload-ueditor-net-controller-contenttype-aspx.md) | verified | medium | 2026-11-07 |
| [UEditor 1.3.x .NET fileUp.ashx 非常规 getshell：无点文件名骗过 getFileExt 白名单 + fileNameFormat 决定最终文件名写入 aspx](web-generic-file-upload-ueditor-13x-net-fileup-nodot-filenameformat-aspx.md) | verified | high | 2026-12-14 |
| [UEditor filePathFormat 模板目录穿越导致任意路径文件写](web-generic-file-upload-ueditor-filepathformat-traversal.md) | verified | high | 2026-11-05 |
| [UEditor 默认 fileAllowFiles 白名单包含 .xml，上传脚本文件导致同源存储型 XSS](web-generic-file-upload-ueditor-default-whitelist-xml-xss.md) | verified | medium | 2026-11-05 |
| [uploadbase64.php 的 data URI 上传：image/php 子类型被直接拼成 .php 后缀写入 Web 目录](web-generic-file-upload-base64-data-uri-subtype-php-webshell.md) | verified | high | 2026-11-08 |
| [uploadPicture_qt.jsp 未授权上传：RandomFileRenamePolicy 保留原始后缀写入 Web 目录](web-generic-file-upload-uploadpictureqt-rename-policy-jsp.md) | verified | medium | 2026-11-05 |
| [UsualToolCMS 8.0 后台 a_templetex.php?x=m 参数直入 file_put_contents：filename/dir/content 可控写 PHP WebShell](web-generic-file-upload-usualtool-templetex-file-put-contents.md) | verified | medium | 2026-11-17 |
| [WAF 按 multipart part 的 Content-Type 判定文件类型：把 shell.asp 的 part MIME 改为 image/gif 即可放行落盘](web-generic-file-upload-waf-content-type-mime-trust-upload-bypass.md) | verified | medium | 2026-12-22 |
| [WebOffice OfficeServer.php 暴露在静态目录：FormData 控制 OPTION=LOADFILE/SAVEFILE 任意文件读 + 任意写 getshell](web-generic-file-upload-weboffice-officeserver-loadfile-savefile-arbitrary-read-write.md) | verified | high | 2026-11-11 |
| [WebPageTest workdone.php 任意 zip 上传解压 + SecureDir 扩展名黑名单删除竞态：并发抢 PHP 执行窗口 RCE](web-generic-file-upload-webpagetest-workdone-zip-race.md) | verified | high | 2026-12-17 |
| [WebSocket socket.io uploadFile 任意文件上传：fileName 路径穿越写 /var/spool/cron 定时任务反弹 Shell](web-generic-file-upload-websocket-socketio-uploadfile-filename-traversal-cron.md) | verified | high | 2026-11-16 |
| [WeiPHP 5.0 前台 upload_root 未授权上传：只 ban php 后缀，phtml/末尾空格绕过直接 getshell](web-generic-file-upload-weiphp5-file-upload-root-noauth-extension-bypass.md) | verified | high | 2026-11-12 |
| [WellCMS 后台上传：白名单只校验 name 后缀，图片转换分支用 filetype 参数覆盖落盘后缀 getshell](web-generic-file-upload-wellcms-attach-create-filetype-extension-override.md) | verified | high | 2026-12-14 |
| [Windows Defender 进程链查杀下 WebShell 命令无回显：Unable to fork 的排查与改用大马 Web 层执行](web-generic-file-upload-defender-process-chain-webshell-command-block.md) | verified | high | 2026-11-11 |
| [Windows NTFS ::$data 后缀绕过文件上传黑名单：校验看到 php::$data，访问 shell.php 仍被解析](web-generic-file-upload-windows-ntfs-data-stream-extension-bypass.md) | verified | high | 2026-11-11 |
| [Windows NTFS ADS 流名可含双引号、星号、尖括号：用 base:<svg onload=alert("XSS")> 这类流名绕过上传文件名字符过滤，命中存储型 XSS 或命令注入](web-generic-file-upload-windows-ads-stream-name-special-chars-xss.md) | verified | medium | 2026-12-21 |
| [Windows 文件名通配符覆盖 GetShell：冒号截断先建空 php 文件，再用 < > " 通配名覆盖写入（SEMCMS 3.9 上传）](web-generic-file-upload-windows-wildcard-filename-overwrite-php.md) | verified | high | 2026-11-15 |
| [WordPress JobBoard Job Listing <=1.2.6 前台注册上传：文本前缀让 mime_content_type 返回 text/plain 通过白名单，.php 落盘 getshell](web-generic-file-upload-jobboard-cve-2024-43243-text-plain-mime-php.md) | verified | high | 2026-12-12 |
| [WordPress WP-DownloadManager <=1.68.11 download-add.php 上传无后缀校验：管理员上传 PHP 直接执行（CVE-2025-10747）](web-generic-file-upload-wordpress-wp-downloadmanager-addfile-no-extension-check.md) | verified | high | 2026-11-05 |
| [WordPress WPBookit <=1.0.4 未授权任意文件上传（CVE-2025-6058）：add_booking_type 的 cover_image_img 先 move 后校验](web-generic-file-upload-wordpress-wpbookit-cve-2025-6058.md) | verified | high | 2026-11-07 |
| [WordPress WPCargo 插件未授权文件上传写 WebShell（CVE-2021-25003）](web-generic-file-upload-wordpress-wpcargo-cve-2021-25003.md) | verified | high | 2026-11-05 |
| [WordPress wpdiscuz 7.0.3 前台任意文件上传：wmuUploadFiles 只校验 MIME 不校验后缀，GIF 头+PHP 代码落盘为 .php 直接 RCE](web-generic-file-upload-wordpress-wpdiscuz-wmuuploadfiles-mime-only-php.md) | verified | high | 2026-11-21 |
| [WordPress 后台 Miscellaneous「Allow File Uploads」+ Allowed file extensions 加 php：管理员会话直接上传 PHP 到 wp-content 执行](web-generic-file-upload-wordpress-misc-allow-php-extension-upload.md) | verified | high | 2026-11-08 |
| [WordPress 后台上传篡改后的合法插件：激活时 file_put_contents 经相对路径把一句话写到 Web 目录](web-generic-file-upload-wordpress-admin-malicious-plugin-file-put-contents-webshell.md) | verified | high | 2026-12-13 |
| [WordPress 后台插件上传 zip GetShell：解压落在 /wp-content/upgrade/<压缩包名>/<木马>.php，安装失败也能直接执行](web-generic-file-upload-wordpress-admin-plugin-zip-upgrade-webshell.md) | verified | high | 2026-12-10 |
| [WPSpins 导入 JSON 的 image URL 用 basename 当文件名：远程下载任意内容写入 uploads，先落盘后查类型 getshell（CVE-2025-24677）](web-generic-file-upload-wpspins-import-image-url-basename-php.md) | verified | high | 2026-12-12 |
| [XiaoCms uploadfile uploadify_upload 的 GET type 参数直接作为 set_limit_type 白名单：type=php 上传 .php WebShell 到 /data/upload/file/](web-generic-file-upload-xiaocms-uploadify-upload-type-param-php.md) | verified | high | 2026-12-18 |
| [XML 上传 XHTML 命名空间 <prefix:script> + javascript: 标签语法：绕过扩展限制的存储型 XSS](web-generic-file-upload-xml-xhtml-namespace-script-xss.md) | verified | high | 2026-11-07 |
| [YCCMS 3.4 CallAction 免登录文件上传：LogoUpload/FileUpload 仅校验客户端 Content-Type，伪造 image/* 即落盘 PHP](web-generic-file-upload-yccms-callaction-content-type-unauth.md) | verified | high | 2026-12-13 |
| [YiFangCMS ≤2.0.5 /api/file/webUploader 分片合并上传：uploadPath/md5value/name 可控写任意 PHP 文件 RCE（CVE-2025-9400）](web-generic-file-upload-yifangcms-webuploader-chunk-merge-rce.md) | verified | high | 2026-11-05 |
| [Z-BlogPHP App Centre 上传 zba 插件包：App::UnPack() 直接 simplexml_load_string（XXE）并按 XML `<file><path>`+base64 `<stream>` 任意写文件落 PHP 后门（CVE-2018-9153）](web-generic-file-upload-zblog-zba-plugin-unpack-xxe-xml-stream-write-webshell.md) | verified | high | 2026-12-21 |
| [ZBZCMS 三处未授权任意文件上传：admin/ajax.php youad_pic、include/up.php run=file、zbzedit/php/zbz.php run=uptxt 按上传名保留 .php 后缀落 Web 目录](web-generic-file-upload-zbzcms-three-unauth-upload-php-webshell.md) | verified | high | 2026-11-16 |
| [Zip Slip 覆盖服务端模板泄露隐藏上下文变量：上传压缩包写 memo.html 后 {{flag}} 直接渲染](web-generic-file-upload-zipslip-template-overwrite-context-variable-leak.md) | verified | high | 2026-11-06 |
| [ZIP 条目名 NUL 截断：白名单看到 .pdf，Windows 解压落盘为 evil.php](web-generic-file-upload-zip-entry-nul-windows-truncation.md) | verified | high | 2026-11-05 |
| [ZIP 解压报错中断校验：超长文件名让 extractTo 失败后 close 档案，逐文件后缀检查被跳过，PHP 木马仍被移入 Web 目录](web-generic-file-upload-zip-extract-fail-close-skip-extension-check-webshell.md) | verified | high | 2026-12-12 |
| [Zip 解压目录穿越（Zip Slip）写入 Web 根目录实现 RCE](web-generic-file-upload-zip-slip-webshell-write.md) | verified | high | 2026-11-05 |
| [ZipSlip 覆盖 Traefik file provider 动态配置：新增路由并用 customRequestHeaders 注入 X-Forwarded-For 绕过 localhost 校验](web-generic-file-upload-zipslip-traefik-dynamic-config-xff-route.md) | verified | high | 2026-12-12 |
| [ZZCMS uploadimg.php 上传：客户端 Content-Type 白名单可伪造 + 后缀黑名单只查 php/asp/jsp 漏 phtml，GIF89a 头 .phtml 图片马落 uploadfiles 目录由 Apache 按 PHP 解析](web-generic-file-upload-zzcms-uploadimg-phtml-extension-blacklist-bypass.md) | verified | high | 2026-12-21 |
| [zzzphp ≤1.7.3 组合链 getshell：upfolder 可控任意目录上传 + zip 白名单 + up_data 自解压到 Web 目录](web-generic-file-upload-zzzphp-upfolder-zip-autounzip-getshell.md) | verified | high | 2026-12-14 |
| [万户OA FileUploadAction 任意文件上传：/defaultroot/upload/fileUpload 保留原始后缀写 Web 目录](web-generic-file-upload-whir-ezoffice-fileupload-action-extension.md) | verified | high | 2026-11-07 |
| [三段式文件上传（fileId 关联）在文件名元数据处路径穿越，跨目录写系统根目录](web-generic-file-upload-multi-step-fileid-filename-traversal.md) | verified | high | 2026-11-09 |
| [上传 .htaccess 过 exif_imagetype + getimagesize 精确尺寸校验：顶部放 6 字节最小 WBMP 头，NUL 起始行被 .htaccess 忽略](web-generic-file-upload-htaccess-wbmp-header-getimagesize-exif-bypass.md) | verified | medium | 2026-12-18 |
| [上传 .htaccess 过 getimagesize 图片校验：顶部加 XBM 文本头两行](web-generic-file-upload-htaccess-xbm-header-getimagesize-bypass.md) | verified | medium | 2026-12-15 |
| [上传 .shtml 借 Apache 既有 SSI 配置执行命令：上传只挡 php 后缀时用 shtml 写 WebShell](web-generic-file-upload-shtml-apache-ssi-exec.md) | verified | high | 2026-11-12 |
| [上传 JAR 利用 Servlet 3.0 META-INF/resources 直接访问：jar 内 JSP 作为静态资源被容器映射执行](web-generic-file-upload-jar-meta-inf-resources-jsp-carrier.md) | verified | medium | 2026-11-10 |
| [上传 SVG 图片触发同源存储型 XSS：<svg><script>alert()</script></svg> 被当作图片放行](web-generic-file-upload-svg-inline-script-stored-xss.md) | verified | high | 2026-11-08 |
| [上传 SVG 经服务端缩略图转换读取本地文件：ImageMagick text: 协议任意文件读取](web-generic-file-upload-svg-imagemagick-text-protocol-file-read.md) | verified | high | 2026-11-06 |
| [上传仅按文件名后缀弱校验，改后缀即可落地任意类型文件](web-generic-file-upload-weak-suffix-bypass.md) | verified | low | 2026-11-04 |
| [上传伪装图片/PDF 触发 Ghostscript/ImageMagick 管道执行：PS 的 %pipe% OutputFile、OutputICCProfile 与 MVG image Over '|cmd'](web-generic-file-upload-ghostscript-ps-pipe-command-execution.md) | verified | medium | 2026-11-17 |
| [上传保存路径由 uploaddir + filename 拼接并自动追加 .txt：把 .php 跨两个可控字段拆开绕过扩展名拦截，再在 filename 尾部塞控制字符（0x00 无效，爆破到 0x02）截断追加的 .txt 落到 ./flag.php](web-generic-file-upload-uploaddir-filename-concat-stx-truncate-suffix.md) | verified | low | 2026-12-20 |
| [上传内容 WAF 组合绕过：<? 短标签 + filename 塞 30 万垃圾字符 + 注释打断 eval( + php://input + 双层 base64 落地加密 webshell](web-generic-file-upload-content-waf-shorttag-junkfilename-comment-eval-phpinput.md) | verified | high | 2026-11-22 |
| [上传内容前后填充大量垃圾标记绕过 WAF 内容检测：300 段 <!*...*!> 包裹 ASPX webshell 落盘](web-generic-file-upload-waf-junk-padding-aspx-content-bypass.md) | verified | medium | 2026-11-08 |
| [上传内容检测只拦 <?php 时用 <script language="php"> 长标签绕过：PHP5 下上传 .php 直接解析执行](web-generic-file-upload-script-language-php-longtag-content-filter-bypass.md) | verified | high | 2026-12-10 |
| [上传内容检测拦截 <?php 后的 PHP5 后门构造：<?= 短标签探测 + assert 拼接 + foreach 变量变量伪全局](web-generic-file-upload-php-shorttag-assert-foreach-content-waf-bypass.md) | verified | medium | 2026-11-21 |
| [上传加密扩展（.so）逆向后构造密文文件上传：zlib 压缩 + 逐字节 XOR 0xC，文件头 32 字节 hex(MD5) + 8 字节小端明文长度 + 8 字节小端密文长度 + 密文，扩展解密还原 .php webshell](web-generic-file-upload-encrypted-upload-so-zlib-xor0c-format-reverse-webshell.md) | verified | medium | 2026-12-20 |
| [上传参数用 file[] 数组让 strstr 名称检查失效：ThinkPHP 递增命名落地 PHP 后爆破文件名](web-generic-file-upload-php-array-name-strstr-bypass-incremental-bruteforce.md) | verified | medium | 2026-12-14 |
| [上传只校验文件名「包含」图片后缀 + 目录 .htaccess AddType 自定义扩展名：rce.png.cyb3r 被解析为 PHP getshell](web-generic-file-upload-filename-contains-image-ext-htaccess-addtype-getshell.md) | verified | medium | 2026-12-20 |
| [上传后无路径回显时的定位：用目录遍历列出上传目录并按文件时间戳比对，找出刚上传的 ASP/ASPX 木马](web-generic-file-upload-upload-path-discovery-traversal-timestamp.md) | verified | high | 2026-11-15 |
| [上传后缀黑名单只列脚本后缀、漏掉 html 家族：同源 uploads 目录落地存储型 XSS](web-generic-file-upload-upload-blacklist-miss-html-family-stored-xss.md) | verified | high | 2026-11-08 |
| [上传成功不回显路径：按源码注释泄露的「日期_md5(文件名+字节数)前10位」规则本地计算出 WebShell URL](web-generic-file-upload-date-md5-filename-size-path-prediction.md) | verified | high | 2026-12-10 |
| [上传扩展名白名单以 JSON 存 MySQL（type 字段）：MySQL 弱口令直连改白名单追加 htaccess 与自定义后缀 → 上传 .htaccess AddType 解析 .xxx Shell](web-generic-file-upload-upload-whitelist-json-db-mysql-weak-password-htaccess-addtype.md) | verified | medium | 2026-12-21 |
| [上传扩展名零校验导致 webshell 落盘](web-generic-file-upload-extension-zero-check.md) | draft | high | 2026-11-04 |
| [上传扩展名黑名单精确 equals 未 trim：filename 尾空格绕过并保留 .jsp 落地](web-generic-file-upload-extension-blacklist-trailing-space.md) | verified | medium | 2026-11-07 |
| [上传接口不校验内容与类型且原始文件名含 ../：穿越写 JSP 到 Tomcat webapps](web-generic-file-upload-upload1-filename-traversal-jsp-webroot.md) | verified | high | 2026-11-05 |
| [上传接口存储方式参数 db 可控：从存库切到落盘，未校验后缀的 JSP 落地 getshell](web-generic-file-upload-storage-mode-param-db-filesystem-jsp.md) | verified | high | 2026-11-15 |
| [上传接口把 allow 参数当扩展名白名单：请求传 allow=php 直接上传 PHP WebShell](web-generic-file-upload-upload-allow-param-whitelist-bypass.md) | verified | high | 2026-11-05 |
| [上传接口用 base64 name 字段决定落盘名、扩展名白名单只看上传文件名：cmd.php.jpg 落成 cmd.php](web-generic-file-upload-supercms-base64-name-rename-php.md) | verified | low | 2026-11-12 |
| [上传文件名固定长度截断绕过后缀校验：.aspx 放进保留前缀、末尾补 .txt 落盘为 ASPX](web-generic-file-upload-filename-fixed-length-truncation-aspx.md) | verified | high | 2026-11-08 |
| [上传文件名尾部斜杠 `a.jsp/` 绕过 WAF 后缀检测：WAF 视为非 jsp，后端规范化后按 a.jsp 落盘](web-generic-file-upload-filename-trailing-slash-waf-extension-bypass.md) | verified | medium | 2026-11-15 |
| [上传文件名尾部追加 \x80-\x99 单字节绕过 PHP 扩展名检查：xxxx.php\x81 成功落盘；文件名含非法 UTF-8 使 json_encode 失败、响应不回显文件地址](web-generic-file-upload-filename-trailing-byte-0x80-0x99-extension-bypass-json-encode-fail.md) | verified | medium | 2026-12-22 |
| [上传文件名目录穿越：单次 replace("../","") 用 ..././ 还原绕过](web-generic-file-upload-single-replace-dotdot-bypass.md) | verified | high | 2026-11-05 |
| [上传文件名穿越 + 自实现解压 entry 名穿越组合：绕过 .zip 后缀限制向任意路径写任意后缀文件](web-generic-file-upload-upload-unzip-double-traversal-any-extension.md) | verified | high | 2026-12-13 |
| [上传文件名路径遍历覆写系统可执行文件：保留执行位 + sh 对非 ELF 文本的回退解释执行（应用 shell 按命令名调用时触发）](web-generic-file-upload-filename-traversal-overwrite-binary-sh-fallback.md) | verified | high | 2026-12-13 |
| [上传文件的签名访问接口 302 Location 泄露真实存储路径：以 ShowDoc visitFile 为例](web-generic-file-upload-signed-visit-302-path-disclosure.md) | verified | high | 2026-11-08 |
| [上传文件缺 Content-Type 触发浏览器 MIME 嗅探：怪异文件名落地同源 HTML/JS 执行](web-generic-file-upload-mime-sniffing-no-content-type-xss.md) | verified | low | 2026-11-07 |
| [上传校验用 end() 取扩展名、用 [count()-1] 拼文件名：PHP 数组插入顺序与数字键错位绕过白名单保存为 .php](web-generic-file-upload-php-array-end-count-order-bypass.md) | verified | high | 2026-11-08 |
| [上传校验规则由请求参数指定：allow_file_ext 覆盖允许后缀，未鉴权 upload_root 接口直接落地可执行脚本](web-generic-file-upload-allow-ext-request-parameter-overrides-check-rule.md) | verified | medium | 2026-12-14 |
| [上传点信任 multipart filename：改后缀为 .jsp 落 Web 目录被 Tomcat 解析 getshell](web-generic-file-upload-multipart-filename-jsp-tomcat-webshell.md) | verified | high | 2026-11-08 |
| [上传点接受 PHP 但明文 WebShell 被查杀，改用加密 WebShell 落地](web-generic-file-upload-encrypted-webshell-av-bypass.md) | verified | medium | 2026-11-04 |
| [上传白名单存于可改配置：后台把 aspx 追加进 UploadFileExtType 后经 .ashx 上传处理程序写入 TempFile 目录拿 shell](web-generic-file-upload-uploadfileexttype-config-aspx-ashx-webshell.md) | verified | high | 2026-12-13 |
| [上传白名单放行 ipa：IPA 自解压把包内 JSP 释放到 Web 目录 getshell](web-generic-file-upload-ipa-autounzip-jsp-webshell.md) | verified | high | 2026-11-05 |
| [上传白名单用 in_array 未开 strict：文件名以数字开头（6php/6.php）松散等于数字 6，通过 range(1,24) 白名单后落盘](web-generic-file-upload-in-array-loose-upload-whitelist-bypass.md) | verified | high | 2026-12-13 |
| [上传目录参数路径穿越写入 /etc/cron.d：cron 自动加载实现 root RCE](web-generic-file-upload-crond-path-traversal-rce.md) | verified | high | 2026-11-07 |
| [上传落地即删场景：分离密钥 XOR loader + 蚁剑自定义编码器落地 WebShell](web-generic-file-upload-xor-split-key-loader-antsword.md) | verified | high | 2026-11-05 |
| [上传请求伪造 Content-Encoding: deflate/gzip 头（body 不压缩）：本地防火墙跳检，后端按明文 multipart 落盘](web-generic-file-upload-content-encoding-deflate-firewall-bypass.md) | verified | medium | 2026-11-17 |
| [上传路径二次回显：数据 URI 上传成功后改 GET 请求同一资料接口，从 headpic 字段拿回随机落盘路径](web-generic-file-upload-get-endpoint-returns-upload-path.md) | verified | high | 2026-11-12 |
| [上传路径用 Path.joinpath 拼接：绝对路径丢弃基准目录实现任意文件写，配合 Flask debug 热重载覆盖已导入依赖库触发 RCE](web-generic-file-upload-joinpath-absolute-path-debug-reload-site-packages-rce.md) | verified | high | 2026-12-13 |
| [上传路径由文件名按 '-' 分段拼接：用 '..' 段值让目录归一化回上传根写 webshell，Host 头满足 SERVER_NAME 配置分支](web-generic-file-upload-filename-segment-dotdot-upload-root.md) | verified | medium | 2026-12-14 |
| [上传过滤拦后缀/<? 内容/exif_imagetype 时用 .user.ini（GIF89a 前缀）+ <script language=php> 图片马绕过并 auto_prepend_file 执行](web-generic-file-upload-user-ini-gif89a-script-longtag-auto-prepend.md) | verified | high | 2026-12-14 |
| [上传重命名字段拼接系统 rename/ping 命令导致命令注入 RCE](upload-filename-param-rename-cmdi.md) | draft | medium | 2026-11-08 |
| [上传黑名单漏 .tpl：覆盖 Smarty demo 的 header.tpl 写入 {phpinfo()} 模板标签，首页渲染即执行](web-generic-file-upload-smarty-tpl-overwrite-header-template-rce.md) | verified | high | 2026-11-16 |
| [东胜物流两处任意文件上传：FileInputHandler/Upload 与 MsWl_HaierMain/File 均不做扩展名白名单](web-generic-file-upload-dongsheng-logistics-extension-no-check.md) | verified | medium | 2026-11-06 |
| [九垠赢系统 Common.ashx uploadtemppicture 未授权上传 ASPX 并执行](web-generic-file-upload-jiuyin-common-uploadtemppicture-aspx.md) | draft | high | 2026-11-05 |
| [九思OA（jsoa）upload.jsp 的 path 参数用 Windows ..\ 反斜杠穿越绕过目录限制 + jspx 黑名单绕过 getshell](web-generic-file-upload-jiusi-oa-upload-jsp-path-backslash-traversal-jspx.md) | verified | medium | 2026-11-14 |
| [云时空 ERP /servlet/fileupload/gpy 未授权任意文件上传：手写 multipart 不用扩展名白名单，JSP 落 uploads/pics 日期目录](web-generic-file-upload-yunshikong-erp-gpy-servlet-unauth-jsp.md) | verified | medium | 2026-11-11 |
| [亿赛通 CDG hiddenWatermark uploadFile：鉴权排除 + 解压 Zip Slip 任意写 Web 目录 JSP](web-generic-file-upload-esafenet-hiddenwatermark-zipslip-webshell.md) | verified | high | 2026-11-12 |
| [亿赛通 CDG uploadSoftWareFile 的 patch 参数未校验路径穿越写入 WebShell](web-generic-file-upload-cdg-uploadsoftware-patch-traversal-webshell.md) | verified | high | 2026-11-05 |
| [亿赛通 UploadFileFromClientServiceForClient：query 参数 a 经 CDGUtil.decode 还原 fileName，未过滤后缀与 ../ 直接写 JSP](web-generic-file-upload-esafenet-uploadfilefromclient-filename-traversal.md) | verified | medium | 2026-11-13 |
| [仅允许 .txt 上传 + 上传后 chmod 000 *：借 strrpos 松比较上传 .htaccess，用 auto_prepend_file/AddType 让 .txt 解析 PHP，且通配符不匹配点文件使 .htaccess/.shell.txt 逃过 chmod](web-generic-file-upload-htaccess-dotfile-chmod-glob-php-exec.md) | verified | high | 2026-12-10 |
| [仅前端 JavaScript 校验上传后缀，禁用脚本、改包或断点修改白名单均可绕过](web-generic-file-upload-clientside-js-whitelist-bypass.md) | verified | high | 2026-11-05 |
| [从前端上传组件 JS 恢复接口契约：补全 pathType 参数、用本地等价上传页生成合法 multipart 基线，Content-Type 伪装 image/png 上传保留 .jsp 后缀落地执行](web-generic-file-upload-frontend-component-param-jsp-rce.md) | verified | medium | 2026-12-13 |
| [任意后缀上传 HTML 到 Web 静态目录形成同源存储型 XSS](web-generic-file-upload-html-static-stored-xss.md) | verified | high | 2026-11-05 |
| [保留图片后缀改 Content-Type 为 text/html 使上传文件被浏览器解析为 HTML](content-type-confusion-html-xss-upload.md) | draft | high | 2026-11-08 |
| [信呼 OA 上传 + task.php?m=qcloudCos|runt&fileid 触发临时文件重命名为 .php：登录态两次请求即 getshell](web-generic-file-upload-xinhu-oa-qcloudcos-runt-fileid-upload-exec.md) | verified | high | 2026-11-08 |
| [信呼OA savetopdfAjax 把 imgbase64 固定写入 upload/logs/<年月>/abc.png，投放恶意备份 JSON 经 createsql 改 flow_set.name 与生成 PHP 完成 getshell](web-generic-file-upload-xinhu-savetopdf-fixed-name-abc-png-chain.md) | verified | high | 2026-12-10 |
| [信呼OA v2.6.3 openkqj api headpic：base64 内容写入 UPDIR/face/kqj{snid}_u{uid}.jpg，sn/ccid 可控得到已知文件名任意文件写](web-generic-file-upload-xinhu-openkqj-headpic-controlled-filename-write.md) | verified | high | 2026-11-08 |
| [先上传无敏感关键词的写文件 JSP 当 stager，再用 Burp Intruder 每请求一个字符分片写入冰蝎马：内容 WAF 在任何单个请求里都看不到完整载荷](web-generic-file-upload-writer-stager-intruder-request-splitting.md) | verified | medium | 2026-12-13 |
| [先落盘后校验的删除竞态：上传并抢访问生成持久 WebShell](web-generic-file-upload-save-then-validate-race.md) | verified | medium | 2026-11-05 |
| [免登录 /File/UploadFile 由 storagetype 头分发到 LocalStorage，路径由 basepath+vguid 拼接、扩展名黑名单漏掉 .ashx](web-generic-file-upload-noauth-storage-factory-header-dispatch-ashx-blacklist.md) | verified | medium | 2026-11-08 |
| [内容型 WAF 按敏感类/函数名拦截时用能力等价 API 替换：ProcessBuilder 顶替 Runtime.exec、RandomAccessFile 顶替 FileOutputStream，功能不变绕过 JSP 上传内容检测](web-generic-file-upload-content-waf-api-equivalence-replacement.md) | verified | medium | 2026-12-13 |
| [凡诺CMS 2.1 upload_json.php 任意文件上传 + IIS `/.php` 路径解析 RCE](web-generic-file-upload-fannuo-cms-upload-json-iis-pathinfo-rce.md) | verified | high | 2026-11-07 |
| [前端 RC4+MD5 上传签名伪造：从源码取密钥后上传 phtml webshell](web-generic-file-upload-frontend-rc4-md5-signature-forge.md) | verified | medium | 2026-11-06 |
| [前端后缀过滤绕过 + 上传先落 Web 服务器再转 S3：临时路径窗口期访问 .phtml 执行 webshell](web-generic-file-upload-clientside-filter-temp-path-s3-transfer-window-rce.md) | verified | high | 2026-12-14 |
| [压缩包内软链接解压导致任意文件读取与写入](web-generic-file-upload-archive-symlink-extract-read-write.md) | verified | high | 2026-11-05 |
| [后台「允许上传文件类型」配置追加 php：管理面自身成为白名单扩容入口](web-generic-file-upload-admin-upload-type-setting-append-php.md) | verified | high | 2026-11-08 |
| [后台上传任意后缀但文件名 time+rand 随机且路径入库：用已有 SQLi 查库回读上传路径 getshell](web-generic-file-upload-random-filename-db-path-sqli-read.md) | verified | high | 2026-11-20 |
| [后台上传类型设置过滤 php：用数据库备份-修改 SQL-恢复篡改 att_type 白名单后上传 PHP getshell](web-generic-file-upload-db-backup-restore-att-type-php-webshell.md) | verified | high | 2026-12-14 |
| [后端仅信任 multipart 的 Content-Type 判断类型，改包即可上传脚本](web-generic-file-upload-content-type-trust-bypass.md) | verified | high | 2026-11-05 |
| [后缀用 ? 拆分为 a?s?p?x 绕过 WAF 关键字，服务端清理非法字符后还原 .aspx](web-generic-file-upload-question-mark-filename-sanitize-waf-aspx-bypass.md) | verified | medium | 2026-11-08 |
| [图片上传 create() 用 shell_exec 拼 ImageMagick convert 命令：$_FILES 文件名追加 .png 后放在单引号内未转义，文件名带单引号/分号可闭合引号注入命令（.git 泄露 + psql dump 取后台口令后利用）](web-generic-file-upload-filename-imagemagick-convert-shell-exec-cmdi.md) | verified | medium | 2026-12-20 |
| [图片二次渲染上传：把 PHP 载荷写进渲染后仍保留的像素/数据块](web-generic-file-upload-image-render-payload-survival.md) | verified | medium | 2026-11-05 |
| [图片头 + ZIP 多语义上传：GIF89a 伪装压缩包，软链接解压读 /flag](web-generic-file-upload-image-zip-polyglot-symlink-read.md) | verified | high | 2026-11-06 |
| [图片白名单上传 + 特殊字符扩展名：IE/Edge 内容嗅探把 GIF8 伪装的 HTML 当页面执行](web-generic-file-upload-ie-edge-content-sniffing-special-ext-xss.md) | verified | medium | 2026-12-14 |
| [图片脏数据前后双向填充绕过主机杀软：只填一侧无效，前后都填后加密 ASP.NET 马落地执行](web-generic-file-upload-image-junk-padding-both-side-av-bypass.md) | verified | medium | 2026-11-08 |
| [图片裁剪接口后缀可控 + GD 重编码存活 JPEG 图片马：FTP 投递经 GD 处理仍幸存的 PHP 载荷 getshell](web-generic-file-upload-cutimage-gd-reencode-jpeg-payload-webshell.md) | verified | medium | 2026-11-21 |
| [图片马绕过文件头/getimagesize/exif_imagetype 类型检测：服务端按检测结果改图片后缀，经文件包含执行](web-generic-file-upload-image-polyglot-header-check-lfi.md) | verified | high | 2026-12-14 |
| [处理后文件名拼路径与后缀校验脱节：info.php. .（点+空格+点）经 trim/deldot 后 Windows 落盘还原 info.php](web-generic-file-upload-deldot-path-recheck-mismatch-dot-space-dot.md) | verified | medium | 2026-12-21 |
| [多后缀文件名 .php.htaccess 上传：服务端从右剥离后缀后仍保存为 .php 并解析执行](web-generic-file-upload-multi-suffix-php-htaccess-right-strip.md) | verified | medium | 2026-11-14 |
| [多层 Base64 请求编码 + 解码型 JSPX dropper 绕过 WAF 写最终 WebShell：上传只含 Base64 解码/FileWriter 的脚本，运行时落盘并定位 Tomcat webroot](web-generic-file-upload-jsp-base64-multilayer-dropper-write-shell.md) | verified | high | 2026-11-15 |
| [天生创想/苦菊 OA UploadHandler 未授权任意文件上传：/upload/index.php?userid=1 不校验后缀直接 move_uploaded_file 落地 PHP](web-generic-file-upload-oa-uploadhandler-unauth-php-webshell.md) | verified | high | 2026-11-17 |
| [头像上传只校验图片文件头与 100x100 尺寸时用 SVG 过关：根元素声明 100px 并内嵌 base64 PNG，<script> 在管理员直接访问头像 URL 时同源执行并 fetch 个人页外带 secret](web-generic-file-upload-svg-avatar-image-header-dimension-check-xss.md) | verified | high | 2026-12-17 |
| [头像上传黑名单后缀大小写敏感：文件名改成 x.PHP 即以 image/jpeg 通过并落盘 .PHP](web-generic-file-upload-uppercase-extension-blacklist-bypass.md) | verified | medium | 2026-11-17 |
| [奇安信 WAF 上传检测绕过：.svc 扩展名探测报 500，20 万垃圾字符文件名/注释块耗尽检测资源后 .ashx WebShell 落地](web-generic-file-upload-dotnet-svc-extension-20w-junk-comment-waf-bypass.md) | verified | high | 2026-12-09 |
| [安全狗 4.0 文件上传绕过：Content-Disposition 超长垃圾参数填充使 WAF 取不到 filename](web-generic-file-upload-safedog4-content-disposition-junk-padding-waf-bypass.md) | verified | medium | 2026-11-17 |
| [对象存储预签名 URL 覆盖 response-content-type 把上传文件当 HTML 渲染的存储型 XSS](web-generic-file-upload-presigned-url-response-content-type-xss.md) | verified | medium | 2026-11-05 |
| [小智 ESP32 管理平台：/api/file/upload 仅取原始后缀且无类型校验，任意文件落 Web 可访问 uploads 目录](web-generic-file-upload-xiaozhi-upload-any-extension-webroot.md) | verified | medium | 2026-11-05 |
| [工单图片上传不校验扩展名且响应只回传文件 ID：借引用附件的业务接口定位 JSP 落地路径 GetShell](web-generic-file-upload-ticket-image-jsp-reference-path.md) | verified | medium | 2026-12-13 |
| [帝国CMS 7.5 后台导入系统模型上传 .mod 执行 PHP 写 Webshell](web-generic-file-upload-empirecms-model-import-mod-php-rce.md) | verified | high | 2026-11-05 |
| [微厦企业商学院学习平台 List_Edit.aspx 上传 aspx GetShell：源码 SaveAs 上传处理未见校验，multipart 直接落盘脚本](web-generic-file-upload-weixia-netschool-list-edit-saveas-aspx.md) | verified | low | 2026-11-15 |
| [恩特客户资源管理系统（ENTER CRM）文件上传三入口：fileupload.jsp 裸流写文件、MailAction saveAttaFile/AppUpload 与 ;.js 后缀黑名单鉴权绕过](web-generic-file-upload-enter-crm-fileupload-mailaction-semicolon-bypass.md) | verified | high | 2026-11-13 |
| [扩展名黑名单漏 .user.ini + ?name= 路径穿越写 auto_append_file，内容正则 (/.+?</s) 被首字节 < 绕过](web-generic-file-upload-user-ini-name-traversal-first-byte-regex-bypass.md) | verified | high | 2026-12-10 |
| [文件头魔数只比对前 4 字节，GIF89a 前缀即可夹带 PHP 代码](web-generic-file-upload-magic-byte-gif-prefix-bypass.md) | verified | high | 2026-11-05 |
| [新闻发布图片上传点不校验后缀直传 JSP，并用首页图片 src 拼接推出落地路径](web-generic-file-upload-news-publish-jsp-no-suffix-check-homedir-img-src-path.md) | verified | medium | 2026-11-08 |
| [无回显上传后按时间戳命名规律爆破落地文件名：盲拿 WebShell 路径](web-generic-file-upload-blind-timestamp-filename-bruteforce.md) | verified | medium | 2026-11-16 |
| [无点文件名上传绕过：filename「jsp」被整体当作扩展名落成时间戳.jsp，WAF 看不到后缀](web-generic-file-upload-dotless-filename-extension-waf-bypass.md) | verified | medium | 2026-11-14 |
| [智慧云教育平台 /api/upload 拦截器白名单未授权上传：随机名仍保留原始 .jsp 后缀](web-generic-file-upload-wisdom-education-upload-whitelist-jsp.md) | verified | medium | 2026-11-07 |
| [服务端图片 URL 抓取转码触发 ImageTragick（CVE-2016-3714）：MVG image over 反引号命令注入 + DNS 外带盲执行](web-generic-imagemagick-imagetragick-image-url-fetch-blind-dns.md) | verified | high | 2026-12-20 |
| [未授权文件上传接口导致对象存储同名对象覆盖](web-generic-file-upload-unauth-object-storage-overwrite.md) | verified | high | 2026-11-05 |
| [未授权文件管理接口：上传/读取/删除三权裸奔](web-generic-file-upload-unauth-file-management-upload-read-delete.md) | verified | high | 2026-11-05 |
| [未鉴权文件上传叠加 ThinkPHP 调试异常页变量泄露落盘路径 getshell](web-generic-file-upload-thinkphp-debug-error-path-leak.md) | verified | high | 2026-11-05 |
| [来客（LKT）电商系统 uploadImg/upload：$_FILES['type'] 经 str_replace('image/','.') 拼成扩展名，后台与未授权 API 均可上传 PHP Getshell](web-generic-file-upload-lkt-uploadimg-type-strreplace-php-webshell.md) | verified | high | 2026-11-11 |
| [某 CMS 后台 accountalert.php 任意上传：仅判 $_FILES 存在，原文件名直写 common/feng_img/ 后 PHP 执行](web-generic-file-upload-cms-accountalert-files-existing-original-name-php.md) | verified | medium | 2026-11-22 |
| [某 Java HCM 未授权文件上传链：二维码 JSP 置 islogon 登录、uploadLogo.do 回显物理路径、filename 为空绕过全局上传校验任意后缀写文件](web-generic-file-upload-empty-filename-path-concat-bypass.md) | verified | high | 2026-11-08 |
| [某协同办公系统上传接口：filename 必须含 @ 且按 @ 分隔为「上传目录+文件名」两段，filename=@1.jsp 直接落 cms/html 目录 getshell](web-generic-file-upload-filename-at-split-dir-filename-upload.md) | verified | medium | 2026-11-08 |
| [某广播系统隐藏 jar 服务（独立端口 RESTEasy /api/saveFile）base64 任意文件上传：deviceCode 须有效可经 /api/list 获取、fileName 相对 E:\fileDir 穿越到 Tomcat webapps](web-generic-file-upload-faith-warning-server-savefile-base64-drive-traversal.md) | verified | high | 2026-11-08 |
| [某应用云平台 Services/Convert/UploadFile.aspx 任意文件上传：原始文件名直接 SaveAs 到 ~/Upload/Video](web-generic-file-upload-dotnet-ava-convert-uploadfile-saveas.md) | verified | medium | 2026-11-07 |
| [校园获奖申报附件上传未校验后缀：prove_file 直接落盘 static/provefile 为 JSP，凭记录 id 经 viewPage 取回路径执行](web-generic-file-upload-school-award-provefile-id-jsp-upload.md) | verified | high | 2026-11-14 |
| [模块导入先解压后校验：导入失败仍把 PHP 木马留在 Web 可访问的 _cache 目录](web-generic-file-upload-import-extract-before-validate-cache-webshell.md) | verified | high | 2026-11-16 |
| [模板上传 relativePath 与原始文件名直拼路径：任意目录、任意后缀文件写入](web-generic-file-upload-template-relative-path-original-filename-arbitrary-write.md) | verified | high | 2026-11-06 |
| [模板批量导入 batchImport Zip Slip：条目名 ../ 穿越写任意文件](web-generic-file-upload-template-batchimport-zipslip-arbitrary-write.md) | verified | high | 2026-11-06 |
| [汇文图书馆系统未授权 /loan/PictureUpload：文件名由 name 参数拼接、后缀取 filename 首个点后内容，jsp 转 txt 可用 1.png.jspx 绕过并目录穿越落 web 根](web-generic-file-upload-libwan-pictureupload-name-concat-firstdot-jspx.md) | verified | high | 2026-11-08 |
| [汉王e脸通任意文件上传：UUID + 原始后缀写入 ServletContext /resource，可落地 JSP](web-generic-file-upload-hanvon-eface-original-suffix-resource-jsp.md) | verified | medium | 2026-11-07 |
| [泛微 e-cology weaver.common.Ctrl 静态资源后缀白名单绕过：URI 以 .css/.cur 结尾跳过 SecurityRuleQX20 校验，反射调用 Service_CheckApp.validateApp 将请求体 ZIP 解压写文件](web-generic-file-upload-weaver-ecology-common-ctrl-css-filter-bypass-service-checkapp-zip-upload.md) | verified | medium | 2026-11-17 |
| [泛微 e-office UploadFile.php 前台 eoffice_logo 分支缺白名单：文件名拼接 logo-eoffice 后缀任意上传 PHP 落盘](web-generic-file-upload-weaver-eoffice-uploadfile-logo-arbitrary-file-upload.md) | verified | high | 2026-11-16 |
| [泛微 e-office UploadFile.php 前台 theme 分支缺扩展名白名单：任意文件以 md5 文件名落 images/themes 并解析 getshell](web-generic-file-upload-weaver-eoffice-theme-arbitrary-upload-md5-filename.md) | verified | high | 2026-11-16 |
| [泛微 e-office10 welink-move 上传 .phP 大小写绕过 + lang/desc-langs 路径穿越文件包含 RCE](web-generic-file-upload-weaver-eoffice10-welink-move-php-lang-include-rce.md) | verified | high | 2026-11-13 |
| [泛微 E10 运维平台未授权上传 PS1 + ms_tools_mv_lib 移动 + updateMaster 触发 PowerShell RCE](web-generic-file-upload-weaver-e10-upload-move-updatemaster-powershell-rce.md) | verified | high | 2026-11-07 |
| [泛微云桥 e-Bridge 任意文件上传：同名 multipart 字段覆盖 O'Reilly MultipartRequest files 哈希表绕过 isSafeFile](web-generic-file-upload-weaver-ebridge-multipart-name-overwrite-jsp.md) | verified | medium | 2026-11-08 |
| [灵当 CRM 微信模块任意 PHP 文件写入：沿 include 链进入 WeiXinApp uploadfile，file_info 控制文件名、php://input 提供内容落地 webshell](web-generic-file-upload-lingdang-crm-uploadfile-php-input-filename-webshell.md) | verified | high | 2026-12-10 |
| [爱客服 PHP 在线客服系统 Event.php uploadimg 黑名单只取 explode('.')[1]：上传 jian.jpg.php 双扩展名绕过并落盘为 .php webshell](web-php-upload-aikefu-uploadimg-explode-first-extension-double-extension-webshell.md) | verified | high | 2026-11-17 |
| [玄武盾 WAF multipart boundary 语法畸变绕过：等号前后空格或 0x09 制表符使 WAF 与后端解析不一致](web-generic-file-upload-xuanwudun-multipart-boundary-whitespace-bypass.md) | verified | medium | 2026-11-15 |
| [用户资料更新接口不校验上传类型，保留原名落盘 Web 目录写 WebShell](web-generic-file-upload-user-controlled-filename-webshell.md) | verified | high | 2026-11-05 |
| [电影 CMS 上传接口只校验 $_FILES['type'] 且上传口令 tu_pass 就在 inc/aik.config.php：改 Content-Type 上传 shell.php getshell](web-generic-file-upload-moviecms-mime-type-config-password-php-upload.md) | verified | high | 2026-12-16 |
| [畸形/非标准 HTTP 请求方法绕过 WAF multipart 上传检测：WAF 只查 POST，后端按路径照常处理上传](web-generic-file-upload-unknown-http-method-waf-body-bypass.md) | verified | medium | 2026-11-15 |
| [禅道 importMiniProgram 后台 zip 解压不校验文件名：并发绕过即时删除写入 PHP 并 RCE](web-generic-file-upload-zentao-importminiprogram-zip-extract-race.md) | verified | high | 2026-11-05 |
| [稻草人企业站 1.1.5 后台图片上传只校验 $_FILES type：改 Content-Type 为 image/jpeg 保留 .php 扩展名上传 getshell](web-generic-file-upload-dcr-cms-admin-upload-content-type-trust.md) | verified | high | 2026-11-22 |
| [系统升级接口硬编码口令 + 上传 ZIP 原地 tar 解压并 chmod PHP：拿到源码里的升级口令即可上传 webshell](web-generic-file-upload-system-upgrade-hardcoded-password-zip-tar-chmod-webshell.md) | verified | high | 2026-12-11 |
| [编辑器图片上传后缩略图 URL 404：查看框架源码从隐藏字段取原图目录 uploadfiles，访问原图路径 PHP 解析 getshell](web-generic-file-upload-editor-thumbnail-404-original-path-hidden-field.md) | verified | high | 2026-11-21 |
| [编辑器图片上传的 d/subs 目录参数可穿越：落盘目录改到 admin 目录，GIF89a 免杀一句话 getshell](web-generic-file-upload-editor-image-dir-param-traversal-upload.md) | verified | high | 2026-11-17 |
| [融媒体系统 sobey-mchEditor 水印上传未鉴权 + 文件名穿越写 JSP 进 Web 根](web-generic-file-upload-sobey-mcheditor-watermark-filename-traversal-jsp.md) | verified | high | 2026-11-07 |
| [被 include 的 UEditor action_upload.php 未加载 config.json：$CONFIG 未初始化，被 CMS 的 $$key 参数注册接管——CONFIG[fileAllowFiles][]=.php、CONFIG[fileFieldName]=file、CONFIG[filePathFormat]=/upload/info、CONFIG[fileMaxSize]=999 改写上传白名单上传 info.php](web-generic-file-upload-ueditor-action-upload-config-variable-register-overwrite.md) | verified | high | 2026-12-20 |
| [讯易 CMS 后台图片上传 SaveToPath 路径可控 + %00 截断：绕过后缀白名单写入 ASPX 冰蝎 Webshell](web-generic-file-upload-xunyi-cms-savetopath-nullbyte-aspx-webshell.md) | verified | medium | 2026-11-17 |
| [超长文件名填充（大量点号/中文字符）绕过 WAF 后缀检测：WAF 长度截断看不到 .asp，IIS6 与应用改名逻辑仍按 .asp 落盘](web-generic-file-upload-long-filename-dots-padding-waf-bypass.md) | verified | medium | 2026-12-22 |
| [跨端图片上传落 Web 端口、管理视图回显文件路径：aspx 失败后换 asp 马 GetShell](web-generic-file-upload-cross-front-path-asp-fallback.md) | verified | medium | 2026-11-20 |
| [迅睿CMS v4.5.4-v4.5.6 联动菜单导入 zip 自动解压到 Web 目录：v4.5.5+ 用文件夹包裹绕过文件检测](web-generic-file-upload-xunruicms-linkage-import-zip-nested-webshell.md) | verified | high | 2026-11-15 |
| [通天星 CMSV6 /inspect_file/upload 未授权上传：folderName 拼进 realPath 可目录穿越且不校验后缀，JSP 落 Web 目录 getshell](web-generic-file-upload-cmsv6-inspect-file-upload-folder-traversal.md) | verified | high | 2026-11-08 |
| [金和 OA C6 saveAsOtherFormatServlet 任意文件上传：fileName 参数同时决定路径与文件名，FileBlod 内容原样写入 Web 目录 getshell](web-generic-file-upload-jhsoft-saveasotherformatservlet-filename-webshell.md) | verified | high | 2026-11-11 |
| [金和 OA C6 UploadFileEditorSave.aspx 的 filename 路径穿越 + 无类型校验：上传 ASP WebShell](web-generic-file-upload-jhsoft-uploadfileeditorsave-path-traversal-asp.md) | verified | high | 2026-11-07 |
| [金微手机商城后台文件管理：上传接口拦 PHP 但改名接口可控，先传普通文件再改名 .php getshell](web-generic-file-upload-jms-backend-upload-rename-webshell.md) | verified | low | 2026-11-18 |
| [金格 iWebOffice OfficeServer.jsp SAVEASHTML 任意文件写入：Linux 下反斜杠当文件名，预创建 \HTML\test\\ 目录后跨目录落 JSP](web-generic-file-upload-iweboffice-saveashtml-linux-backslash-folder-write.md) | verified | medium | 2026-11-16 |
| [金盘图书馆 OPAC 两处上传保留原始后缀：/opac/shelf/upload 与 /opac/upload/upload 任意扩展名落盘](web-generic-file-upload-goldlib-opac-original-extension-upload.md) | verified | high | 2026-11-07 |
| [金蝶云星空 ScpSupRegHandler 尾点空后缀绕过与 ../ 目录穿越任意文件上传](web-generic-file-upload-kingdee-scpsupreghandler-dot-traversal.md) | verified | high | 2026-11-12 |
| [雷池 WAF 高防护文件上传绕过：Content-Disposition 畸形 filename、重复 file part 与空格语法造成解析差异](web-generic-file-upload-safeline-multipart-filename-parser-differential.md) | verified | high | 2026-11-12 |
| [非标准上传格式：不写 multipart，自定义 filename: 1.jsp 头行 + 正文当文件，只解析标准 multipart 的 WAF 看不到文件](web-generic-file-upload-nonstandard-filename-header-line-parser.md) | verified | medium | 2026-11-10 |
| [鱼跃CMS 后台插件/主题 ZIP 上传只校验 .zip 扩展名：解压后不校验包内文件，PHP 木马落 plugins/ 与 public/theme/ 直接 getshell](web-generic-file-upload-yuyuecms-plugin-theme-zip-unzip-webshell.md) | verified | high | 2026-11-16 |
| [黑名单关键字被替换为空时，双写 php 使过滤后恢复可解析后缀](web-generic-file-upload-blacklist-double-write-bypass.md) | verified | high | 2026-11-05 |
| [黑名单未去除文件名尾点：info.php. 绕过，Windows 落盘自动去尾点还原 .php](web-generic-file-upload-blacklist-trailing-dot-windows-php.md) | verified | high | 2026-12-21 |
| [黑名单漏掉 Apache 默认 PHP 解析后缀，phtml/pht/php3 可直接执行](web-generic-file-upload-apache-alternate-php-extension.md) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
