# 通用文件包含

## 这层是什么

本地/远程包含、伪协议与日志包含。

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
| [.NET Handler getTxt 的 path 直拼 FileStream：读取 web.config 等任意站点文件](web-generic-file-inclusion-dotnet-handler-gettxt-path-read.md) | verified | high | 2026-11-05 |
| [74CMS v4.2.126 前台任意文件读取：Cookie members_bind_info[temp_avatar] 路径穿越进 _save_avatar() 的 copy()，把 db.php 复制为 data/upload/avatar/<yymmdd>/<md5(uid.time())>.jpg 后下载](web-php-74cms-avatar-temp-cookie-traversal-copy-file-read.md) | verified | high | 2026-12-18 |
| [74CMS 后台数据库备份文件名可预测：/data/backup/database/YYYYMMDD_N/YYYYMMDD_N_1.sql，按日期枚举即可未授权下载整库 SQL](web-php-74cms-database-backup-date-counter-name-unauth-download.md) | verified | high | 2026-12-18 |
| [AnythingLLM normalizePath 空格穿插绕过：../ ../anythingllm.db 经 /api/system/logo 读库文件、remove-logo 删除文件（CVE-2024-5211）](web-generic-file-inclusion-anythingllm-normalizepath-space-traversal.md) | verified | low | 2026-12-09 |
| [Apache HTTPD CVE-2021-41773/42013：%2e 编码绕过路径规范化，穿越读文件与 cgi-bin RCE](web-generic-file-inclusion-apache-cve-2021-41773-normalize-bypass.md) | verified | high | 2026-11-07 |
| [Apache httpd 用 Files/Deny 保护源码、RewriteRule 拼接用户路径时，经 CVE-2024-38475 在 URL 注入 %3F 截断替换串读取被禁源码](web-generic-file-inclusion-apache-cve-2024-38475-rewrite-source-read.md) | verified | medium | 2026-12-12 |
| [Artery ERP FormStudioUpdater#getStudioFile 任意文件读取：fileStr 只替换斜杠未过滤 ..\ 穿越](web-generic-file-inclusion-artery-erp-formstudioupdater-getstudiofile.md) | verified | medium | 2026-11-07 |
| [Artery ERP LoginServlet 用 errorpage 参数做内部转发：op=login 触发异常后读取 /WEB-INF/web.xml](web-generic-file-inclusion-artery-erp-loginservlet-errorpage-forward.md) | verified | high | 2026-11-07 |
| [ASP.NET file_down.aspx 的 file 参数直拼 Server.MapPath("../upfile/affix/")：../ 回跳下载源码与任意站点内文件](web-generic-file-inclusion-dotnet-file-down-mappath-traversal.md) | verified | high | 2026-11-08 |
| [ASP.NET FileDownload.aspx：README 泄露源码 → XFF 伪造 + Base64 路径穿越读取 web.config 凭据](web-generic-file-inclusion-aspnet-filedownload-xff-base64-traversal.md) | verified | high | 2026-11-07 |
| [ASP.NET MVC API 的 HomewAttachDownload 把 path 参数直接交给 Server.MapPath + FileStream 流式下载：path=/bin/App_global.asax.dll 可拖走编译程序集](web-generic-file-inclusion-dotnet-api-homewattachdownload-path-read.md) | verified | high | 2026-11-13 |
| [ASP.NET 下载接口 WAF 拦截 ../ 后用正反斜杠交替 ..\/\/\ 穿越读取 web.config](web-generic-file-inclusion-aspnet-mixed-slash-dotdot-waf-bypass-webconfig-read.md) | verified | medium | 2026-11-14 |
| [ASP.NET 报表参数路径遍历读取 web.config：泄露 MachineKey 与敏感配置](web-generic-file-inclusion-aspx-report-param-traversal-webconfig.md) | verified | high | 2026-11-05 |
| [baijiacms file_delete 相对路径直拼 attachment/ 后 unlink：uploader op=remove 与分类 thumb_old 两处入口任意文件删除](web-generic-file-inclusion-baijiacms-file-delete-path-traversal-unlink.md) | verified | high | 2026-11-16 |
| [baijiacms 备份删除 op=delete 把 Base64 解码后的 id 拼进 config/data_backup/：is_dir 后 rmdirs 递归删除任意目录](web-generic-file-inclusion-baijiacms-database-backup-delete-base64-rmdirs.md) | verified | high | 2026-11-16 |
| [BossCMS ueditor action=delete 任意文件删除：path 仅校验 upload/ 前缀，../ 穿越后 dir::delete 直接 unlink](web-generic-file-inclusion-bosscms-ueditor-delete-path-traversal-unlink.md) | verified | high | 2026-11-13 |
| [BossCMS ueditor listfile 目录遍历：folder 参数直拼 upload/ 后 opendir/readdir 列出任意目录](web-generic-file-inclusion-bosscms-ueditor-listfile-folder-traversal.md) | verified | high | 2026-11-13 |
| [BossCMS 后台备份删除 func=delete 的 id 直拼 backup/sql/：../ 穿越 dir::delete 任意文件删除（未授权可调用）](web-generic-file-inclusion-bosscms-backup-delete-id-traversal-unlink.md) | verified | high | 2026-11-16 |
| [BossCMS 数据备份下载 id 直拼 SYSTEM_PATH/backup/sql/：../../ 穿越 readfile 下载 mysql.ini.php 泄露数据库凭据](web-generic-file-inclusion-bosscms-backup-download-id-traversal-readfile.md) | verified | high | 2026-11-13 |
| [Cacti 1.1.27 CVE-2017-16661：clog.php 的 filename 经 dirname(path_cactilog).'/'.basename(filename) 拼路径，把 Cacti Log Path 设为 /etc/tmp.log 后 filename=passwd 读取 /etc/passwd](web-generic-file-inclusion-cacti-cve-2017-16661-clog-filename-path-cactilog-dirname-read.md) | verified | high | 2026-12-22 |
| [Catfish CMS V4.2.35 multimedia/index.php 把 path 拼进 plugins/ 后 file_get_contents：路径穿越读文件，isImage 扩展名校验被 PHP<5.3.4 空字节截断（%00.jpg）绕过](web-generic-file-inclusion-catfish-multimedia-plugins-path-traversal-null-byte.md) | verified | medium | 2026-12-15 |
| [chfs（CuteHttpFileServer）/chfs/downloaddir 目录下载路径穿越：../ 逃逸共享根目录读取任意目录](web-generic-file-inclusion-chfs-downloaddir-directory-traversal.md) | verified | low | 2026-11-11 |
| [Codiad 文件管理器打开文件不检查 is_link：借 GitHub 导入仓库带入符号链接读取任意文件，目录符号链接可把 /etc 或 / 挂进项目浏览](web-generic-file-inclusion-codiad-filemanager-symlink-open-arbitrary-read.md) | verified | medium | 2026-12-22 |
| [CRM getFile 接口 fileName 与 folder/sCorpName 拼接导致路径穿越任意文件读取](web-generic-file-inclusion-crm-getfile-filename-folder-traversal.md) | verified | medium | 2026-11-05 |
| [deleteSiteFile.do 同用 decodeFromWeb 占位编码还原 ..\：反斜杠穿越删除 Web 目录外任意文件](web-generic-file-inclusion-java-token-decode-traversal-delete.md) | verified | high | 2026-11-17 |
| [Discuz!X 3.4 后台任意文件删除：版块编辑 replybgnew 仅过 parse_url host 检查即拼进 unlink](web-generic-file-inclusion-discuz-admin-replybgnew-unlink-delete.md) | verified | high | 2026-12-14 |
| [Discuz!X ≤3.4 前台任意文件删除：出生地资料字段存 ../ 路径入库，再上传同字段图片触发 unlink](web-generic-file-inclusion-discuz-birthprovince-profile-unlink-delete.md) | verified | high | 2026-12-14 |
| [Django 拨号记录下载接口 szName 拼接路径穿越任意文件读取（16 位 token 门槛）](web-generic-file-inclusion-django-token-download-szname-traversal-read.md) | verified | high | 2026-11-05 |
| [DocSys 预览/打开接口 readRealDocContentEx 与删除接口不校验 path：目录穿越任意文件读取与删除](web-generic-file-inclusion-docsys-preview-read-delete-path-traversal.md) | verified | medium | 2026-11-08 |
| [download_handler.php 的 path 参数直接进 readfile()：str_replace 逗号→斜杠后目录遍历读 /etc/passwd、/var/log/*、/etc/php.ini、/proc/net/tcp 等任意文件](web-generic-file-inclusion-download-handler-path-readfile-traversal.md) | verified | high | 2026-12-17 |
| [elFinder CVE-2022-26960 路径遍历：getFullPath 归一化正则忽略双斜杠 //../，用 root 前缀路径骗过 _inpath 读写根目录外文件](web-generic-file-inclusion-elfinder-cve-2022-26960-double-slash-normalize-traversal.md) | verified | high | 2026-11-14 |
| [Emlog Pro tpl.php 旧图删除路径拼接：origin_image 经 str_replace(BLOG_URL) 后拼 ../../../../ 直连 unlink 任意文件删除](web-generic-file-inclusion-emlogpro-tpl-upload-origin-image-unlink-delete.md) | verified | high | 2026-12-12 |
| [FastAPI file_management 的 file 参数路径穿越：以 root 读取 /etc/shadow 与任意文件](web-generic-file-inclusion-fastapi-file-management-traversal.md) | verified | high | 2026-11-05 |
| [FE 系统三处 Servlet 参数直入 File/FileInputStream：imagePath、base64 filename 与 pdf 前缀穿越读取](web-generic-file-inclusion-fe-system-servlet-param-arbitrary-read.md) | draft | high | 2026-11-05 |
| [FileUploadServlet 的加密 path/filename 解密后直接拼进 File：后台任意文件下载与删除](web-generic-file-inclusion-fileuploadservlet-encrypted-path-download.md) | verified | high | 2026-11-08 |
| [Flask send_file 下载接口路径拼接穿越：仅拦 flag/config 关键字时读源码与任意文件](web-generic-file-inclusion-flask-sendfile-download-traversal.md) | verified | high | 2026-11-06 |
| [Flowise 未授权任意文件读取：get-upload-file/openai-assistants-file 的 chatId 路径拼接穿越读取 database.sqlite](web-generic-file-inclusion-flowise-get-upload-file-chatid-traversal.md) | verified | high | 2026-11-07 |
| [FortiGate SSL VPN CVE-2018-13379：lang 参数 snprintf(0x40) 截断吃掉 .json，预认证路径遍历读 sslvpn_websession 泄露明文账号密码](web-generic-file-inclusion-fortigate-cve-2018-13379-lang-snprintf-truncation-websession.md) | verified | high | 2026-12-15 |
| [GitLab 10.7.x GitignoreTemplate API 模板名路径穿越：%2e%2e%2f 读取目录外文件，配合项目导入软链接读取任意文件](web-generic-file-inclusion-gitlab-gitignore-template-api-traversal-symlink-read.md) | verified | medium | 2026-11-22 |
| [GitLab Repository Commits API 未授权任意文件读取（CVE-2026-85706）：尾斜杠绕过 workhorse 路由并信任 file.path](web-generic-file-inclusion-gitlab-commits-api-file-path-unauth-read.md) | verified | high | 2026-11-05 |
| [Go strings.NewReplacer 单次替换 ../ 为空：URL 路径用双写 ....// 还原出 ../ 穿越读取 users.json](web-generic-file-inclusion-go-newreplacer-dotdot-doublewrite-bypass.md) | verified | high | 2026-11-08 |
| [Grafana 8.x CVE-2021-43798 插件目录穿越任意文件读取：取 secret_key 解密数据源口令并接管 PostgreSQL](web-generic-file-inclusion-grafana-cve-2021-43798-secretkey-datasource-postgres-rce.md) | verified | high | 2026-11-09 |
| [Hoverfly /api/v2/simulation 的 bodyFile 只挡绝对路径：../ 相对路径穿越读任意文件（PUT 可重复读）](web-generic-file-inclusion-hoverfly-simulation-bodyfile-relative-traversal.md) | verified | high | 2026-11-08 |
| [Hsycms 后台 Database 控制器 name 拼 $this->root.$name：downloadsql 任意文件下载（读 config.php）+ delsql unlink 任意文件删除（删 install.lock 重装）](web-generic-file-inclusion-hsycms-database-name-downloadsql-delsql-traversal.md) | verified | high | 2026-12-15 |
| [ICPAS php/exportrecord.php downname 任意文件下载：双重 URL 解码后直接 fopen/fread 流式输出](web-generic-file-inclusion-icpas-exportrecord-downname-file-download.md) | verified | high | 2026-11-10 |
| [ICPAS php/getjson.php jsondata[filename] 路径穿越：读取 Web 目录任意文件](web-generic-file-inclusion-icpas-getjson-path-traversal-read.md) | verified | low | 2026-11-07 |
| [Java CMS 下载接口 decodeFromWeb 还原 ..\：自研占位编码 + 反斜杠穿越读取 Web 目录外任意文件](web-generic-file-inclusion-java-token-decode-traversal-download.md) | verified | high | 2026-11-17 |
| [Java new File(root, path) + FileUtils.readFileToString 路径穿越读取任意文件](web-generic-file-inclusion-java-new-file-root-path-traversal-read.md) | verified | high | 2026-11-05 |
| [Java Path.resolve 绝对路径覆盖：%5c 反斜杠归一化为 / 后读取沙箱内任意文件](web-generic-file-inclusion-java-path-resolve-absolute-override.md) | verified | high | 2026-11-06 |
| [Java Web 任意文件下载题：读 WEB-INF/web.xml 定位 Controller，下载 .class 字节码提取 Base64 常量得 flag](web-generic-file-inclusion-webinf-webxml-class-base64-flag.md) | verified | high | 2026-12-14 |
| [JFinalCMS /ajax/html 的 html 参数目录穿越：render 模板路径拼接导致未授权任意文件读取](web-generic-file-inclusion-jfinalcms-ajax-html-render-traversal.md) | verified | high | 2026-11-11 |
| [JFinalCMS 前台 /common/file/download 的 fileKey 直拼 Web 根路径：../../ 穿越读取任意文件](web-generic-file-inclusion-jfinalcms-common-download-filekey-traversal.md) | verified | high | 2026-11-08 |
| [JFinalCMS 后台 /admin/database/delete 备份名直接拼路径：../../ 穿越删除 Web 根目录外任意文件](web-generic-file-inclusion-jfinalcms-database-delete-backup-name-traversal.md) | verified | high | 2026-11-08 |
| [JFinalCMS 后台 TemplateController 路径穿越三连：edit/save/delete 拼接 directory/fileName，读/写/删任意文件](web-generic-file-inclusion-jfinalcms-template-controller-traversal-read-write-delete.md) | verified | medium | 2026-11-11 |
| [JHSoft OA DownLoadBgImage.aspx 的 path 参数直入 Server.MapPath/File.OpenRead：任意文件读取](web-generic-file-inclusion-jhsoft-downloadbgimage-path-read.md) | verified | medium | 2026-11-07 |
| [JHSoft OA UploadFileDownLoadnew.aspx 的 fcform 分支 FilePath 路径穿越：任意文件读取](web-generic-file-inclusion-jhsoft-uploadfiledownloadnew-fcform-traversal.md) | verified | medium | 2026-11-07 |
| [JSP getuploadimage.jsp 的 00 截断任意文件读取：图片后缀校验与 JDK 1.7.0_40 前 NUL 路径截断（CVE-2023-47473）](web-generic-file-inclusion-jsp-null-byte-jdk7-getuploadimage.md) | verified | high | 2026-11-12 |
| [LFI 借 /proc/<pid>/fd/<N> 引用进程已打开的上传文件：多文件字段重复上传喷洒 fd 号 + 猜 PID，使随机名上传的 JAR/载荷经静态初始化块把 LFI 变 RFI/RCE](web-generic-file-inclusion-proc-pid-fd-uploaded-file-fd-spray-jar-static-initializer.md) | verified | medium | 2026-12-22 |
| [LibreOffice OLE 外部链接读文件：ODT content.xml 的 xlink:href 指向本地文件，text:section-source 整文件嵌入回显](web-generic-file-inclusion-libreoffice-ole-link-odt-external-file-read.md) | verified | high | 2026-11-15 |
| [LibreOffice ≤5.4.4/6.0.0 FODS 公式 WEBSERVICE 本地文件读取（CVE-2018-6871）：上传 .fods 转 PDF 即把 /etc/passwd 渲染进输出](web-generic-file-inclusion-libreoffice-fods-webservice-cve-2018-6871-file-read.md) | verified | medium | 2026-12-15 |
| [lmxcms 后台文件管理 fid[]=id#####path 任意文件删除：路径来自请求未过滤，unlink(ROOT_PATH.$path)](web-generic-file-inclusion-lmxcms-file-delete-fid-path-unlink.md) | verified | high | 2026-11-15 |
| [LuckyFrameWeb /common/download 直接把 fileName 拼进下载路径：../ 路径穿越任意文件读取与删除](web-generic-file-inclusion-luckyframeweb-download-filename-traversal.md) | verified | medium | 2026-11-05 |
| [Maccms 后台模板广告文件 m=template-adsinfo-file 参数路径穿越任意文件读取](web-generic-file-inclusion-maccms-backend-template-adsinfo-file-traversal-read.md) | verified | high | 2026-11-06 |
| [MCMS 5.3.1 模板删除路径穿越：fileName=`/..` 绕过 `../`/`..\` 黑名单删除整个 template 目录](web-generic-file-inclusion-mcms-5-3-1-template-delete-slash-dotdot-bypass.md) | verified | high | 2026-11-13 |
| [MCMS 模板删除接口 fileName 未过滤 ../：TemplateAction.delete 可路径穿越删除任意目录](web-generic-file-inclusion-mcms-template-delete-traversal.md) | verified | medium | 2026-11-10 |
| [mee-admin CommonFileController 任意文件下载：/mee/common/file 的 filePath 直接拼接导致路径穿越](web-generic-file-inclusion-mee-admin-common-file-filepath-traversal.md) | verified | medium | 2026-11-08 |
| [MES 下载接口 fileName 直接拼接路径导致任意文件读取（downloadImages/downloadLayout/imagesPreview.jsp）](web-generic-file-inclusion-mes-download-filename-path.md) | verified | high | 2026-11-05 |
| [MetaCRM JSP include/forward 参数未过滤导致任意文件读取（限 Tomcat 目录）](web-generic-file-inclusion-crm-jsp-include-forward-param-read.md) | verified | high | 2026-11-07 |
| [MetaCRM 后台 download.jsp AES 参数路径穿越任意文件读取（读 dbinfo.prop 取数据库口令）](web-generic-file-inclusion-crm-download-jsp-aes-path-traversal.md) | verified | high | 2026-11-07 |
| [MetInfo 6.0.0 include/thumb.php dir 路径穿越读取 config_db.php 数据库凭据](web-generic-file-inclusion-metinfo-thumb-dir-config-read.md) | verified | high | 2026-11-05 |
| [MetInfo 6.1.3 后台二次任意文件删除：save.php 的 para_list 数组与变量变量 para<id> 未过滤写入 met_plist.info，parameter.php?action=del&type=5 取出后 file_unlink("../../".info) 路径穿越删 install.lock](web-generic-file-inclusion-metinfo-parameter-plist-unlink-second-order-file-delete.md) | verified | high | 2026-12-17 |
| [MikroTik Winbox CVE-2018-14847：用 ./../ 绕过 tokenize 路径检查实现未授权任意文件读](web-generic-file-inclusion-mikrotik-winbox-cve-2018-14847-traversal-read.md) | verified | medium | 2026-11-07 |
| [MRCMS 文件管理 delete.do 不校验 path：目录穿越删除任意文件](web-generic-mrcms-file-manager-path-traversal-arbitrary-delete.md) | verified | high | 2026-12-13 |
| [MrDoc 文集 MD 导出图片路径穿越：/media/../ 与 <img src> 读取任意文件并打包下载](web-generic-file-inclusion-mrdoc-md-export-media-path-traversal.md) | verified | high | 2026-11-10 |
| [MuYuCMS 后台 editor dir_list：dir_path 不校验导致任意目录遍历，模板在线编辑改包列出全盘](web-generic-file-inclusion-muyucms-editor-dir-list-path-traversal.md) | verified | high | 2026-11-16 |
| [MuYuCMS 后台 editor get_file 任意文件读取：file_path 只过不可编辑后缀黑名单后直接回显文件内容](web-generic-file-inclusion-muyucms-editor-get-file-arbitrary-read.md) | verified | high | 2026-11-16 |
| [MuYuCMS 后台三处文件删除接口路径不校验：filedelur、tb+name 与 delete_node 穿越 unlink 任意文件](web-generic-file-inclusion-muyucms-admin-three-endpoints-arbitrary-delete.md) | verified | high | 2026-11-16 |
| [MyBB 后台把 uploadspath 设置改为任意相对目录 + 附件删除 orphaned_files[] 拼接 unlink：站内任意文件删除（install/lock 除外）](web-generic-file-inclusion-mybb-uploadspath-orphaned-files-unlink-delete.md) | verified | high | 2026-12-14 |
| [MydeCMS 后台附件与模板删除接口 path 参数可控：ids 逗号列表与 id[] 数组拼接导致任意文件与目录删除](web-generic-file-inclusion-mydecms-delete-path-ids-traversal.md) | verified | high | 2026-11-16 |
| [MyuCMS 前台未授权任意文件下载（bbs/index/download 的 is_file+readfile）：枚举 ThinkPHP runtime 日志提取后台账号密码口令](web-generic-file-inclusion-myucms-bbs-download-log-credential.md) | verified | high | 2026-12-14 |
| [Nexus Repository 3 未授权路径遍历任意文件读取（CVE-2024-4956）：多重 %2f 与 ../ 绕过 URI 归一化](web-generic-file-inclusion-nexus-repository-encoded-slash-traversal-cve-2024-4956.md) | verified | high | 2026-11-08 |
| [nginx alias 缺少尾部斜杠导致 /images../ 路径穿越任意文件读取](web-generic-file-inclusion-nginx-alias-off-by-slash-traversal.md) | verified | high | 2026-11-08 |
| [Node/archiver 打包下载 bookIds 路径穿越：/proc/self/cwd/database.js 读源码与数据库凭据](web-generic-file-inclusion-node-archiver-bookids-zip-traversal.md) | verified | high | 2026-11-08 |
| [OA getfile.jsp 与 mappingAddress 接口参数直接进 FileInputStream 导致任意文件读取](web-generic-file-inclusion-oa-getfile-mappingaddress.md) | verified | medium | 2026-11-05 |
| [OA 下载/转发 Servlet 直接 new File/FileInputStream，file 与 dir 参数任意文件读取](web-generic-file-inclusion-oa-logfiledownload-createfwfromjoa-arbitrary-read.md) | verified | high | 2026-11-05 |
| [OFCMS 后台模板管理路径穿越读写：getTemplates 读 html/xml/css/js，save 以 dirs/file_name/file_content 写任意路径文件](web-generic-file-inclusion-ofcms-template-read-write-path-traversal.md) | verified | high | 2026-11-15 |
| [PerfreeBlog 后台主题文件接口 path 未规范化：getFileListByTheme 目录遍历泄露绝对路径 + getFileContent 任意文件读取](web-generic-file-inclusion-perfreeblog-theme-path-traversal-read.md) | verified | high | 2026-12-11 |
| [PL/pgSQL 触发器 Web 应用的 /static/ 处理把后缀 path 直拼 pg_read_file('<app>/static/' || path)：../ 目录遍历任意文件读](web-generic-file-inclusion-plpgsql-pg-read-file-static-path-traversal.md) | verified | medium | 2026-12-16 |
| [Python os.path.join 绝对路径覆盖基目录导致目录穿越与任意文件读取](web-generic-file-inclusion-python-os-path-join-absolute-traversal.md) | verified | high | 2026-11-05 |
| [SeaCMS 12.9 后台 admin_safe.php download 未校验 file：绝对路径任意文件下载/读取](web-generic-file-inclusion-seacms-admin-safe-arbitrary-file-download.md) | verified | high | 2026-11-08 |
| [SeaCMS 后台 admin_files.php?action=del 前缀校验 + ../uploads/../ 穿越：unlink 任意文件删除](web-generic-file-inclusion-seacms-admin-files-del-prefix-traversal-unlink.md) | verified | high | 2026-12-11 |
| [SolarWinds Serv-U CVE-2024-28995：InternalDir/InternalFile 混合分隔符绕过遍历检查，未授权任意文件读取](web-generic-file-inclusion-solarwinds-serv-u-cve-2024-28995-internaldir-traversal.md) | verified | high | 2026-11-08 |
| [Spring Boot @IgnoreAuth /file/download 按 fileName 拼接 classpath:static 路径：../../db.sql 未授权穿越读数据库脚本](web-generic-file-inclusion-springboot-ignoreauth-download-filename-traversal.md) | verified | high | 2026-12-10 |
| [Spring Boot 的 /api/fileDownload?fileName= 任意文件读：枚举 /proc/self/fd/N 取出运行中 JVM 已打开的 fat jar/源码（含 /etc/passwd、进程启动信息）](web-generic-file-inclusion-springboot-filedownload-proc-self-fd-jar-read.md) | verified | medium | 2026-12-16 |
| [TuziCMS 后台 delSqlFiles 把 sqlfilename 拼进 unlink 路径：任意文件删除可删 install.lock 等](web-generic-file-inclusion-tuzicms-database-delsqlfiles-unlink.md) | verified | medium | 2026-11-16 |
| [Windows 下载接口只替换正斜杠，反斜杠 ..\ 穿越读取任意文件](web-generic-file-inclusion-windows-backslash-download-traversal.md) | verified | high | 2026-11-04 |
| [Xceedium Xsuite read_sessionlog.php logFile 路径穿越：....// 双写绕过 ../ 过滤，未授权任意文件读取拿源码](web-generic-file-inclusion-xceedium-read-sessionlog-logfile-dotdot-traversal.md) | verified | medium | 2026-12-17 |
| [XiaoCms 后台 database import 的 paths[] 未过滤 ../：delete_dir(DATA_DIR.'bakup/'.$path.'/') 递归删除任意目录](web-generic-file-inclusion-xiaocms-database-import-paths-traversal-delete-dir.md) | verified | high | 2026-12-18 |
| [YCCMS 3.4 后台图片管理 deletall 把 pid 数组直拼 uploads 路径进 unlink：pid[]=../任意文件 跨目录删除](web-generic-file-inclusion-yccms-picaction-pid-unlink.md) | verified | high | 2026-11-17 |
| [yxcms 1.2.6 修改头像时 oldheadpic 未过滤直接拼 $this->uploadpath 后 @unlink：路径穿越任意文件删除（删全局过滤文件→注入 / 删安装锁→重装）](web-generic-file-inclusion-yxcms-oldheadpic-unlink-path-traversal.md) | verified | medium | 2026-12-15 |
| [zipDownload 与 export 两个打包下载接口的 path 参数穿越：从单文件读取到整站源码与数据库备份打包](web-generic-file-inclusion-zipdownload-export-path-traversal.md) | verified | medium | 2026-11-08 |
| [万户OA deleteFile.jsp 任意文件删除：delpath 被过滤但 delfile 未校验](web-generic-file-inclusion-whir-ezoffice-deletefile-traversal-delete.md) | verified | high | 2026-11-07 |
| [万户OA 两处任意文件下载：down.jsp name 穿越与 download_ftp path/filename 拼接](web-generic-file-inclusion-whir-ezoffice-down-jsp-download-ftp.md) | verified | high | 2026-11-07 |
| [下载接口 fileName 需 Base64 解码：编码目录穿越路径读取任意文件与 bash_history](web-generic-file-inclusion-base64-filename-traversal-download.md) | verified | high | 2026-11-05 |
| [下载接口 path 参数绝对路径任意文件读取：读 /etc/shadow 与网卡配置，破解口令 SSH 登录](web-generic-file-inclusion-download-path-abs-read-shadow-ssh.md) | verified | high | 2026-11-18 |
| [下载接口“先移动后下载”两段式任意文件读取：../ 校验仅告警未退出，先把目标文件移入受信目录再按纯文件名下载](web-generic-file-inclusion-move-to-trusted-dir-then-download-two-step-read.md) | verified | high | 2026-12-14 |
| [下载接口按 file 参数原样读取：泄露联调说明、内部路由索引与 admin.php 源码](web-generic-file-inclusion-download-param-source-disclosure.md) | verified | high | 2026-11-06 |
| [下载接口的 .php 后缀黑名单区分大小写：Windows 不敏感文件系统下 DownName=download.Php 绕过并读出 PHP 源码](web-generic-file-inclusion-download-php-suffix-strpos-case-bypass.md) | verified | high | 2026-12-19 |
| [下载接口路径穿越读取用户 ~/.aws/credentials：从任意文件读取升级为 AWS AK/SK 接管 S3](web-generic-file-inclusion-download-traversal-aws-credentials.md) | verified | high | 2026-11-13 |
| [下载模板接口 delete 标志客户端可控：false 改 true 即删除服务器文件，filePath 可扩展任意文件删除](web-generic-file-inclusion-downloadservlet-delete-flag-file-delete.md) | verified | high | 2026-11-20 |
| [九垠赢系统 HttpCombiner css 参数任意文件读取并覆盖 StaticCss.css](web-generic-file-inclusion-jiuyin-httpcombiner-css-read-overwrite.md) | verified | high | 2026-11-05 |
| [九思OA dl.jsp 整段 query Base64 解码后 FileName 未校验：路径穿越任意文件读取](web-generic-file-inclusion-jiusi-oa-dl-jsp-query-base64-filename-traversal.md) | verified | high | 2026-12-13 |
| [云网OA report/download.do 的 fileName 直接拼接根路径：相对路径穿越任意文件下载](web-generic-file-inclusion-cloudweb-report-download-filename-traversal.md) | verified | medium | 2026-11-12 |
| [亿赛通 CDG DecryptApplication 任意文件读取：filePath 直入 new File/FileInputStream + getRequestURI 子串校验被 ;login/;SystemConfig 绕过](web-generic-file-inclusion-cdg-decryptapplication-filepath-read.md) | verified | high | 2026-11-06 |
| [任意文件下载 + /proc/self/cmdline 定位启动配置：下载 application-local.yml 取 MySQL/Redis/MongoDB/MQTT 凭据，密码复用登录 SSH root](web-generic-file-inclusion-download-proc-cmdline-config-credential-reuse.md) | verified | medium | 2026-12-11 |
| [任意文件下载只黑名单 strstr($f,'../') 却在 readfile 前自拼 .. 前缀：传绝对路径 /home12/... 让前缀归一回站点目录，绕过过滤读源码与数据库配置](web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass.md) | verified | medium | 2026-11-18 |
| [任意文件读取后定位 Flask/gunicorn 源码：/proc/self/environ 的 PWD 与 SUDO_COMMAND 指向 restart.sh，脚本里 gunicorn webapp:app 推出项目源码路径再按 flask_script 目录结构读 views.py](web-generic-file-inclusion-proc-self-environ-pwd-sudo-command-gunicorn-source-path.md) | verified | medium | 2026-12-16 |
| [任意文件读取时改读 /proc/1/environ：从容器 PID 1 环境变量中直接取 FLAG 与环境秘密](web-generic-file-inclusion-proc-1-environ-env-flag-read.md) | verified | high | 2026-12-11 |
| [任意文件读取读 .bash_history 定位 SSH 私钥与明文口令：读 id_rsa 直接登录主机](web-generic-file-inclusion-bash-history-ssh-key-host-takeover.md) | verified | high | 2026-12-10 |
| [任意文件读取读 MySQL ibdata1：正则恢复 admin 账号 MD5 与明文密码，登录后台经网盘重命名 JSP 拿 SYSTEM（OA 案例）](web-generic-file-inclusion-mysql-ibdata1-admin-plaintext-password.md) | verified | high | 2026-11-18 |
| [低版本 Java File 类 0x00 截断绕过硬编码后缀与 exists 校验：拼接 taskID 的下载接口实现路径穿越任意文件下载](web-generic-file-inclusion-java-file-null-byte-hardcoded-suffix-file-read.md) | verified | high | 2026-12-14 |
| [单次 str_replace("../","") 双写绕过：.../...// 还原 ../，后台 delDir 递归删除任意目录](web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir.md) | verified | high | 2026-11-21 |
| [双重 URL 编码 + ./../ 交替：绕过连续目录穿越黑名单读取任意文件](web-generic-file-inclusion-double-encoded-alternating-dotdot-traversal.md) | verified | high | 2026-11-07 |
| [可写 extAttrs.fileName 目录穿越：下载接口按资源记录路径读取任意文件](web-generic-file-inclusion-extattrs-filename-traversal-download.md) | verified | high | 2026-11-05 |
| [后台图片 URL 先入库后 unlink 的二次任意文件删除：images_url 存 ../rmme.txt，删除图片时删根目录文件](web-generic-file-inclusion-cms-image-url-second-order-unlink-delete.md) | verified | medium | 2026-11-15 |
| [后台备份管理 backup 参数未过滤：跨目录 readfile 任意文件下载 + delDir 递归删除任意目录](web-generic-file-inclusion-backup-param-download-delete-traversal.md) | verified | high | 2026-11-16 |
| [后台数据库备份下载 downfile 的 name 参数直接拼接：../ 穿越下载任意文件源码](web-generic-file-inclusion-backup-downfile-name-traversal-read.md) | verified | high | 2026-11-16 |
| [后台数据库备份文件名可预测且存于公开目录：爆破 Ymd-His 时间戳下载 .sql.gz 拖库（含管理员哈希）](web-generic-file-inclusion-kyxscms-backup-timestamp-name-bruteforce-download.md) | verified | high | 2026-12-14 |
| [后台模板管理只校验路径包含 template 子串：template/../ 绕过实现目录外任意文件读取与写入](web-generic-file-inclusion-template-substring-check-dotdot-read-write.md) | verified | high | 2026-11-16 |
| [后台清除缓存 clearCache[] 元素未过滤：相对 runtime 拼接后 delFile 递归删除任意文件与目录](web-generic-file-inclusion-clearcache-array-item-traversal-deldir.md) | verified | high | 2026-11-16 |
| [在线监控信息管理平台 downloadFile.action 的 filePath 直接拼接导致 ../ 路径遍历任意文件下载（实测读取 /etc/passwd）](web-generic-file-inclusion-monitoring-platform-downloadfile-filepath-traversal.md) | verified | high | 2026-11-11 |
| [文件包含绝对路径 WAF 绕过：/./ 与 // 经 VFS 归一化等价（/etc///.//././/passwd）、/wtt/../etc/passwd 用非标准目录前缀+单个 ../ 规避连续 ../ 规则，并改包含非常见路径](web-generic-file-inclusion-absolute-path-vfs-normalization-waf-bypass.md) | verified | medium | 2026-12-22 |
| [文件包含读取 Windows SAM 备份并破解 NTLM 哈希获取明文口令](web-generic-file-inclusion-windows-sam-ntlm-crack.md) | verified | medium | 2026-11-04 |
| [文件查看接口对目录与不存在路径返回不同提示：把“是不是目录”变成枚举 oracle，扫出 .hidden 等隐藏目录再读文件](web-generic-file-inclusion-view-file-directory-oracle-hidden-dir-enum.md) | verified | high | 2026-11-08 |
| [文件读取参数先黑名单后解码：%2e%2e%2f 绕过 .. 与 / 检查](web-generic-file-inclusion-encoded-dotdot-predecode-blacklist-bypass.md) | verified | high | 2026-11-05 |
| [文件读取接口只校验路径必须包含固定目录子串：携带该目录前缀再 ../ 穿越读取任意文件](web-generic-file-inclusion-required-dir-substring-check-dotdot-bypass.md) | verified | high | 2026-12-14 |
| [文档转换服务调用 mmark 时 {{filename}} 包含指令读取任意本地文件](web-generic-file-inclusion-mmark-include-directive-file-read.md) | verified | high | 2026-11-05 |
| [日志查看接口 log_file_name 路径遍历：已认证任意文件读取到 SSH 私钥登录主机](web-generic-file-inclusion-log-reader-log-file-name-traversal-ssh-key.md) | verified | high | 2026-12-13 |
| [易优CMS 会员 delupload 接口 filename 单次 str_replace 绕过：..././ 还原 ../ 删除站点任意文件](web-generic-file-inclusion-eyoucms-uploadify-delupload-singlepass-dotdot-unlink.md) | verified | high | 2026-12-14 |
| [易优CMS 用户头像 filename 二次删除：先把 /robots.txt 设为头像，再次改头像触发 unlink 删除站点根目录文件](web-generic-file-inclusion-eyoucms-user-avatar-filename-second-order-unlink.md) | verified | medium | 2026-12-13 |
| [未授权任意文件读取：admin/api.update/read 的 encode 参数按 GBK 字节逐位 base36 编码，逆向 encode 后读 config/database.php 与日志](web-generic-file-inclusion-admin-api-update-read-base36-encode-path.md) | verified | high | 2026-11-12 |
| [极致CMS 后台 deletePicAll：16 进制绕过引号过滤的 SQL 注入控制 litpic 路径实现任意文件删除](web-generic-file-inclusion-jizhicms-deletepicall-hex-sqli-unlink.md) | verified | medium | 2026-11-17 |
| [某 CMS 恢复接口 action=delete 对提交的 filename 直接 unlink：filename=../../index.php 路径穿越任意文件删除](web-generic-file-inclusion-cms-recovery-action-delete-filename-traversal-unlink.md) | verified | low | 2026-12-22 |
| [某协同办公系统 file-delete 接口信任 sys_file.pathname：用堆叠 SQL 注入改写附件记录路径后 unlink 任意文件（删 config/my.php 触发重装）](web-generic-file-inclusion-collab-office-sqli-sysfile-pathname-unlink-arbitrary-delete.md) | verified | medium | 2026-12-21 |
| [某应用云平台 download.aspx 任意文件下载：file 参数直拼 Server.MapPath("~"+file) 读取站点内 web.config 等](web-generic-file-inclusion-dotnet-ava-download-aspx-server-mappath.md) | verified | high | 2026-11-07 |
| [校园获奖申报 downloadFile 把 fileName 与 fileType 直接拼成路径：../ 穿越下载 tomcat-users.xml，错误页还泄露 Tomcat 绝对路径](web-generic-file-inclusion-school-award-downloadfile-filename-type-traversal.md) | verified | high | 2026-11-14 |
| [模板详情接口 relativePath 直拼 new File + readFileToString：任意文件读取与目录列举](web-generic-file-inclusion-template-detail-relative-path-read.md) | verified | high | 2026-11-06 |
| [汉王e脸通 filePath 拼接任意文件读取：imgDownload 与 exportResourceByFilePath 直接回显](web-generic-file-inclusion-hanvon-eface-filepath-fileinputstream.md) | verified | high | 2026-11-07 |
| [泛微 E-mobile cdnfile 接口任意文件读取：/client/cdnfile/1C/Windows/win.ini 返回服务器系统文件，Linux 路径 302 时按 Windows 目标改读 win.ini](web-generic-file-inclusion-weaver-emobile-cdnfile-win-ini-arbitrary-read.md) | verified | medium | 2026-12-12 |
| [泛微 E10 downloadFile/downloadMonitorSelfFile 的 0981- 编码路径穿越：未授权任意文件读取](web-generic-file-inclusion-weaver-e10-0981-dash-path-traversal-read.md) | verified | high | 2026-11-07 |
| [自实现 HTTP 服务把请求行路径直接 fopen 且不校验 ../：POST /../flag 读取根目录 flag](web-generic-file-inclusion-ctf-httpd-request-path-dotdot-flag-read.md) | verified | medium | 2026-11-08 |
| [自实现静态服务器 ends_with 白名单校验 + snprintf("public/%s", 1024) 定长拼接：构造超长 /../ 路径让截断吃掉白名单后缀，fopen 实际穿越 public/ 读文件](web-generic-file-inclusion-static-server-suffix-whitelist-snprintf-truncation.md) | verified | high | 2026-12-13 |
| [致远 OA A8 AIEdocCorrectController downloadErrorReport 后台任意文件读取](web-generic-file-inclusion-seeyon-aiedoc-correct-downloaderrorreport.md) | draft | high | 2026-11-05 |
| [读点路径段取自数据库字段的二次任意文件读取：找同表未过滤 UPDATE 把模板字段写成 ../../index.php，再经 siteinfo.php 的 read_tpl 穿越读取（ZZCMS）](web-generic-file-inclusion-second-order-db-field-template-read.md) | verified | high | 2026-12-12 |
| [通天星 CMSV6 *_downLoad.action 的 path 相对路径穿越：CommonBaseAction#downLoad 的 tomcat/ 字符串检查被跨平台分隔符/规范化绕过，读 Tomcat 日志取管理员 session](web-generic-file-inclusion-cmsv6-standardlogin-download-path-traversal.md) | verified | high | 2026-11-08 |
| [通天星 CMSV6 downloadLogger.action 的 fileName 直入文件读取：Windows 绝对路径任意文件下载（win.ini 验证）](web-generic-file-inclusion-cmsv6-downloadlogger-filename-read.md) | verified | medium | 2026-11-08 |
| [通天星 CMSV6 StandardReportMediaAction_getImage 的 filePath/fileOffset/fileSize 直读文件：任意文件下载（win.ini 回显）](web-generic-file-inclusion-cmsv6-getimage-filepath-offset-read.md) | verified | high | 2026-11-08 |
| [金盘 download.jsp items 参数路径穿越：ROOTPATH 拼接后直接 FileInputStream 任意文件读取](web-generic-file-inclusion-goldlib-download-items-traversal-read.md) | verified | medium | 2026-11-07 |
| [金盘 FileController /admin/tools/file/delete：file 参数拼 ROOTPATH 后直接删除任意文件](web-generic-file-inclusion-goldlib-file-controller-delete-traversal.md) | verified | medium | 2026-11-07 |
| [鱼跃CMS 后台 deltheme 的 name 参数直拼 public/theme/ 后递归删除：../ 穿越删除任意目录](web-generic-file-inclusion-yuyuecms-deltheme-name-traversal-directory-delete.md) | verified | high | 2026-11-16 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
