# SQL 注入

## 这层是什么

注入类型、绕过、堆叠与二次注入。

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
| [.NET Entity.FindAll/Meta.DBO.Select 字符串拼接 SQL：登录 GetByName 时间盲注、编辑用户 ConfirmName、列表 GetPager 的 strWhere 注入](web-dotnet-entity-findall-concat-sqli-login-confirmname-getpager.md) | verified | high | 2026-11-08 |
| [.NET Handler 参数直拼 MSSQL：getCities/getPersonInfo 用 @@VERSION 报错回显注入](web-generic-sqli-dotnet-handler-mssql-param-concat-version.md) | verified | high | 2026-11-05 |
| [.NET iBatis 映射 XML 用 $ 做 LIKE 拼接：WCF SOAP 接口 FindAllStudentByCondition 的 UserName 注入（$ 替换 vs](web-generic-sqli-dotnet-ibatis-dollar-like-soap.md) | verified | high | 2026-11-16 |
| [.NET OA 遗留测试页泄露 TimeStamp/VerifyCode 绕过 asmx 请求校验，RestoreEmail 参数 update 型 SQL 注入](web-generic-sqli-dotnet-testpage-verifycode-asmx-update-sqli.md) | verified | high | 2026-11-17 |
| [.NET 参数直拼 Oracle 查询：itemid/key 用 dbms_xdb_version.checkin(user) 报错注入](web-generic-sqli-dotnet-oracle-error-dbms-xdb-checkin.md) | verified | high | 2026-11-05 |
| [.NET 密码重置页信任客户端 JSON Cookie：UserCookie 键值直拼 SQL 的注入点](web-generic-sqli-dotnet-usercookie-json-hashtable-initpwd.md) | verified | medium | 2026-11-17 |
| [360webscan 白名单 URL 绕过：命中 webscan_white_url 的后台接口整体跳过过滤，POST 参数直拼 UPDATE 注入](web-generic-sqli-360webscan-whitelist-url-bypass.md) | verified | medium | 2026-11-08 |
| [360webscan 黑名单下的堆叠注入写 WebShell：PDO query 直执行 `;SELECT ... INTO OUTFILE`，绕开 union/and 与函数过滤](web-generic-sqli-360webscan-stacked-outfile-webshell.md) | verified | high | 2026-11-08 |
| [74cms v4.2.126 前台 jobs_list 标签库 jobs_listTag 把 GET 的 lat/lng 直拼进 $this->field 的地图距离 ROUND 表达式：ThinkPHP字段子句 SQL 注入，extractvalue 报错回显](web-generic-sqli-74cms-jobs-list-tag-lat-lng-field-injection.md) | verified | high | 2026-12-18 |
| [74cms 后台 admin_category.php 的 id 参数 SQL 注入（CNVD-2020-45697）：edit_color GET UNION 回显与 edit_color_save POST 时间盲注](web-generic-sqli-74cms-admin-category-edit-color-id.md) | verified | medium | 2026-11-21 |
| [74cms 魔改 ThinkPHP 3.2.3 新增 match/match_mode/match_with 全文检索运算符：AGAINST ("$str") 双引号直接拼接注入，绕过 I() 过滤经数组参数与 Cookie 进入 where（四处前台注入点）](web-generic-sqli-74cms-thinkphp-match-operator-against-quote-injection.md) | verified | high | 2026-12-18 |
| [Access/JET 数据库盲注：无注释、无报错注入，改用 exists(sElect(1) from 表) 的正常/表不存在报错做布尔 oracle，select( 绕过 select+空白 WAF](web-generic-sqli-access-jet-exists-select-paren-waf-bypass.md) | verified | high | 2026-11-15 |
| [addslashes 后 substr 截断到固定长度：末尾悬空反斜杠吃掉 SQL 包裹引号，配合另一参数 OR 1=1# 登录绕过](web-generic-sqli-addslashes-then-substr-truncation-quote-breakout.md) | verified | high | 2026-12-13 |
| [AES 加密 SQL 参数注入：前端 JS 泄露 key/iv 解出 WHERE 片段，自定义 sqlmap tamper 做 AES-CBC+Hex+Base64+URL 编码布尔盲注拖库](web-generic-sqli-aes-cbc-encrypted-param-sqlmap-custom-tamper.md) | verified | high | 2026-11-14 |
| [AI WAF 语义拦截下的 MySQL 版本注释绕过：/*!50000union*/ 被当成注释、MySQL 仍执行](web-generic-sqli-ai-waf-mysql-versioned-comment-bypass.md) | verified | high | 2026-11-06 |
| [Ampache <=3.9.1 search.php last_play 规则数值上下文 SQL 注入：Dba::escape 的 PDO::quote 去引号只能防字符串拼接，rule_1_input 直接拼进 UNIX_TIMESTAMP 表达式（CVE-2019-12385）](web-generic-sqli-ampache-last-play-numeric-context-escape.md) | verified | high | 2026-12-14 |
| [Apache Fineract CVE-2017-5663：REST 端点 @QueryParam("sqlSearch") 未过滤——SearchParameters 传入 buildSqlStringFromClientCriteria 后以 " and (" + sqlSearch + ")" 直接拼进 SELECT 的 SqlBuilder，持 client/loan/center/staff/group 读权限的登录用户即可 SQL 注入](web-generic-sqli-fineract-sqlsearch-cve-2017-5663-search-param-concat.md) | verified | medium | 2026-12-21 |
| [App 登录接口 Oracle UNION 注入伪造整行凭证：9 列类型对齐、按“弱密码”提示定位密码列，配合用户枚举与自有编码重放实现任意用户登录](web-generic-sqli-oracle-union-login-forge-row-type-mapped-password-probe.md) | verified | high | 2026-11-21 |
| [ArangoDB AQL 登录注入：单引号闭合 FILTER 后 RETURN {_id: 'users', role: 'admin'} 伪造 admin Document 绕过 pyArango 校验](web-generic-sqli-arangodb-aql-login-injection-pyarango-document-role-forge.md) | verified | high | 2026-12-20 |
| [Artery ERP workflow.sqlResult 未授权 SQL 注入：params/sql 直接交给 executeQuery](web-generic-sqli-artery-erp-workflow-sqlresult-unauth.md) | verified | high | 2026-11-07 |
| [asmx SOAP WebService 参数 SQL 注入：sqlmap -r 标记注入点直落 PostgreSQL/MSSQL 数据库命令执行](web-generic-sqli-asmx-soap-param-sqlmap-os-shell.md) | verified | high | 2026-11-12 |
| [ASP.NET WebForms 报表 txtWhere 拼接 WHERE：') 闭合与 1/DB_NAME() 报错注入](web-generic-sqli-aspnet-webforms-report-txtwhere-mssql.md) | verified | high | 2026-11-05 |
| [ASP.NET 审计 bin 反编译后追踪 ExeDataSet：search.aspx 筛选参数与 orderdetail.aspx sid 直接拼接 MSSQL 语句，配合 g=p 绕过登录跳转](web-generic-sqli-aspnet-exedataset-search-orderdetail-concat.md) | verified | high | 2026-12-14 |
| [ASP.NET 成绩查询 sortname 排序参数 ORDER BY 报错注入：updatexml 经 XML 响应带出库名](web-generic-sqli-aspnet-sortname-orderby-updatexml.md) | verified | high | 2026-11-08 |
| [ASP.NET 登录框调 SQL Server 存储过程校验：AND/OR 万能密码在 EXEC 语法处报错，用 11','xx'-- 闭合参数后堆叠 xp_cmdshell 开命令执行](web-generic-sqli-mssql-stored-proc-login-stacked-xpcmdshell.md) | verified | high | 2026-12-16 |
| [Axis2 业务 SOAP 服务参数 SQL 注入：services/<服务>.<服务>HttpSoap11Endpoint 的 urn 参数加标记交 sqlmap 时间盲注](web-generic-sqli-axis2-soap-service-param-sqlmap.md) | verified | high | 2026-12-14 |
| [Base64 编码参数的 SQL 注入：cid=MTE= 解码后拼接，sqlmap 用 base64encode tamper 跑通 MSSQL 报错/内联/时间盲注](web-generic-sqli-base64-encoded-param-tamper.md) | verified | high | 2026-11-18 |
| [beescms 后台 admin_ajax.php?action=order 把 table/field 直接拼进 UPDATE：动态表列名标识符注入 + 报错回显](web-generic-sqli-beescms-admin-ajax-order-table-field-update-injection.md) | verified | high | 2026-11-15 |
| [beescms 后台多处数字型参数未过滤：admin_book 删除/批量删除、admin_channel cate_id、admin_category parent 直拼 SQL 报错注入](web-generic-sqli-beescms-admin-multi-point-numeric-delete-parent-injection.md) | verified | high | 2026-11-15 |
| [beescms 登录处 SQL 注入：fl_value 单次黑名单可双写绕过，query() 报错回显 updatexml 读库](web-generic-sqli-beescms-login-blacklist-double-write-error-injection.md) | verified | high | 2026-11-15 |
| [BlueCMS ad_js.php ad_id 未加引号直接拼接：trim+addslashes 形同虚设的数字型联合注入](web-generic-sqli-bluecms-adjs-ad-id-union-injection.md) | verified | high | 2026-11-15 |
| [board/comment 二次注入：category 经 addslashes 入库后，评论时原样读出拼进 comment 的 INSERT；category 存 `/*`、评论 content 填 `*/#` 跨请求闭合注释，content=(select load_file(...)) 回显读文件](web-generic-sqli-board-category-second-order-comment-split-loadfile.md) | verified | high | 2026-12-20 |
| [BootDo 列表接口 `${sort} ${order}` 文本拼接：Map 隐藏参数 sort/order 的 ORDER BY SQL 注入](web-generic-sqli-bootdo-sort-order-token.md) | verified | high | 2026-11-05 |
| [C/S 客户端 gzip 压缩 SOAP 请求里的原始 SQL 语句等长替换重放：ExecuteDataSet 接口直接执行客户端 SQL，Oracle 以 select user / utl_inaddr 带外确认](web-generic-sqli-gzip-soap-executedataset-sql-statement-replace.md) | verified | medium | 2026-12-13 |
| [Cacti 1.2.x–1.2.16 认证后 data_debug.php site_id 堆叠注入：UPDATE settings.path_php_binary，graph_realtime.php shell_exec 执行命令](web-generic-sqli-cacti-cve-2020-35701-data-debug-site-id-stacked-settings-rce.md) | verified | high | 2026-11-13 |
| [CCFlow/CCBPM Demo Port_Emp 未授权 SQL 注入：报错/UNION 取管理员口令并伪造 privateKey 令牌](web-generic-sqli-ccflow-demo-port-emp-unauth.md) | verified | high | 2026-11-05 |
| [CicadasCMS 后台内容扩展字段 SQL 注入：自定义模型字段值未经参数化直接拼接进 t_cms_content_模型表 的 insert/update 并 Statement.executeUpdate](web-generic-sqli-cicadascms-model-field-concat-injection.md) | verified | medium | 2026-12-10 |
| [ClickHouse SQL 注入手法：系统表枚举、union all + groupArray 提取、布尔/时间/报错盲注与 file()/OUTFILE/url()/executable() 表函数扩展](web-generic-sqli-clickhouse-enumeration-blind-table-functions.md) | verified | high | 2026-12-10 |
| [ClickHouse 盲注：FROM 前置 + INTERSECT/JOIN ON LIKE 绕过 select.*from 黑名单](web-generic-sqli-clickhouse-from-first-intersect-join-blind.md) | verified | high | 2026-11-07 |
| [CMS 后台入口 IN_ADMIN 使 daddslashes 跳过 sqlinsert 关键字过滤：留言/反馈模块 columnid 未加引号数值 SQL 注入](web-generic-sqli-cms-in-admin-sqlinsert-bypass-columnid.md) | verified | high | 2026-12-20 |
| [CMS 后台查询分析器直连 SQL Server：xp_cmdshell 以 SYSTEM 执行命令并经 mshta 反弹会话](web-generic-sqli-cms-query-analyzer-xp-cmdshell-mshta-reverse.md) | verified | high | 2026-12-14 |
| [CMS 语言路由 REQUEST_URI 路径段 SQL 注入：web_language_ml 把 URL 前两段直拼 language_url 查询](web-generic-sqli-cms-request-uri-path-language-blind.md) | verified | medium | 2026-11-15 |
| [CmsEasy 7.7.4 后台数据库恢复 db_dir 路径穿越：上传文件内容当 SQL 脚本执行（updatexml 报错注入/任意文件读取）](web-generic-sqli-cmseasy-dorestore-upload-sql-file-execution.md) | verified | high | 2026-11-16 |
| [CMSEasy crossall execsql 加密参数 SQL 注入泄露管理员凭证](cmseasy-crossall-execsql-encrypted-sqli-admin-credential.md) | verified | high | 2026-11-08 |
| [CmsEasy 后台语言包 add/edit_action：id 直接拼接 getrows，inject_check 黑名单不拦 and/if/benchmark 可时间盲注](web-generic-sqli-cmseasy-language-admin-id-benchmark-blacklist-bypass.md) | verified | high | 2026-12-14 |
| [College Management System 图书搜索 book_name/book_author 直拼 SELECT：POST 表单 UNION 回显库名版本（faculty.php 与 university.php 同源两处）](web-generic-sqli-college-mgmt-book-search-post-union.md) | verified | high | 2026-11-08 |
| [Content-Type 双头混淆：WAF 判为文件上传、Tomcat 按表单解析的 SQLi 绕过](web-generic-sqli-content-type-dual-header-waf-bypass.md) | verified | high | 2026-11-05 |
| [CookieShop 订单多条件查询 JPQL 字符串拼接注入（name/phone/address 可控）](cookieshop-custorder-search-jpql-concat-injection.md) | verified | high | 2026-11-08 |
| [CordysCRM departmentIds 经 StringJoiner 拼入 FIELD() 再进 MyBatis ${orderByClause}：列表接口 SQL 注入](web-generic-sqli-cordyscrm-departmentids-field-orderby.md) | verified | medium | 2026-11-05 |
| [Couchbase N1QL 注入：ENCODE_JSON/system:keyspaces 指纹识别、UNION 枚举键空间与 SUBSTR 布尔逐字符提取](web-generic-sqli-couchbase-n1ql-union-boolean-extraction.md) | verified | high | 2026-11-20 |
| [Craft Commerce sort 参数 ORDER BY 时间盲注（CVE-2026-29172）](web-generic-sqli-craft-commerce-sort-orderby-time-blind.md) | verified | high | 2026-11-05 |
| [crmeb_java 后台多处 MyBatis ${} 拼接注入：订单核销 keywords 与用户列表 groupId 直接进 where](web-generic-sqli-crmeb-java-mybatis-dollar-concat-injection.md) | verified | high | 2026-12-11 |
| [CSP 违规报告 SQL 注入：report-uri 收到的 document-uri/blocked-uri/violated-directive 由攻击者可控，构造违规页面 URL 把注入载荷随 csp-report 送进后端库取账号](web-generic-sqli-csp-report-uri-document-uri-blocked-uri-injection.md) | verified | medium | 2026-12-22 |
| [CVE-2017-11444：某开源 CMS（<4.1.5.10）搜索接口把 $_GET 数组键名拼进 SQL 条件（只转义值不处理键），参数名塞反引号+`)` 闭合后 `/**/union/**/select/**/` 注入回显 user()（json 搜索 members.json 与常规搜索 members/ 两入口）](web-generic-sqli-cms-cve-2017-11444-search-get-array-key-injection.md) | verified | high | 2026-12-22 |
| [CVE-2026-1207 Django PostGIS raster band index 未校验导致堆叠 SQL 注入](web-generic-sqli-django-postgis-raster-band-index.md) | verified | high | 2026-11-05 |
| [CVE-2026-155170 pgsql-deparser 标识符漏引用注入：AST 里名字不含引号，反解析裸写 `;`/`--`/`)` 让一条 simple query 变成两条语句](web-generic-sqli-pgsql-deparser-identifier-injection-simple-query.md) | verified | high | 2026-12-25 |
| [Cynthia 项目管理系统用户列表 LIKE 拼接时间盲注：initUser=true 的 userName 直入 JDBC Statement](web-generic-sqli-cynthia-user-list-like-time-blind.md) | verified | high | 2026-11-07 |
| [DedeCMS V5.6 member/buy_action.php 表前缀 SQL 注入：用支付分支回显的 pd_encode/pd_verify 当加密 oracle，%26 夹带 & 绕过 common.inc.php 前缀过滤，parse_str + foreach $$k 变量覆盖 $cfg_dbprefix](web-generic-sqli-dedecms56-buy-action-parse-str-cfg-dbprefix-sqli.md) | verified | medium | 2026-12-20 |
| [DedeCMS V6.0.3 后台 member_do.php 会员管理 SQL 注入：delmembers 时间盲注与 edituser UPDATE 拼接](web-generic-sqli-dedecms-v6-member-do-multi-branch.md) | verified | high | 2026-11-16 |
| [DedeCMS V6.0.3 后台 sys_admin_user_edit.php 删除管理员 id 拼接 SQL 注入（safecode 校验可用会话取得）](web-generic-sqli-dedecms-v6-sys-admin-user-delete.md) | verified | medium | 2026-11-16 |
| [desc `secret_{$table}` 反引号标识符注入：table 传 test` ` where 1=2 union select ...，用空格标识符当别名让第二条 SELECT 的 UNION 读 flag](web-generic-sqli-desc-backtick-identifier-union-injection.md) | verified | medium | 2026-12-15 |
| [Discuz 后台 UCenter 应用 ID 二次注入：addslashes 转义写入 config_ucenter.php 后被 PHP 字面量还原丢失，note_exists 拼接触发 SQLi](web-generic-sqli-discuz-uc-appid-second-order-config-addslashes.md) | verified | high | 2026-12-14 |
| [Discuz 插件把用户输入当 DB::format 的 %i 占位符：ORDER BY 原样拼接致 SQL 注入，extractvalue 报错注入回显](web-generic-sqli-discuz-plugin-db-format-percent-i-order-by-injection.md) | verified | medium | 2026-12-22 |
| [Django CVE-2026-1312：order_by + FilteredRelation 带点别名走 RawSQL 导致 SQL 注入](web-generic-sqli-django-orderby-filteredrelation-period-alias.md) | verified | high | 2026-11-05 |
| [Django FilteredRelation 列别名未校验：annotate/alias 的 **kwargs 键注入 SQL](web-generic-sqli-django-filteredrelation-alias.md) | verified | high | 2026-11-05 |
| [DM 企业建站登录处用 htmlentities(..., ENT_NOQUOTES) “过滤”：单双引号都不转义，email/password 直接拼进 SELECT 造成登录 SQL 注入](web-generic-sqli-dm-cms-login-htmlentities-ent-noquotes.md) | verified | medium | 2026-12-13 |
| [DocSys/MxsDoc /getUserList.do 的 userName 经 MyBatis ${} 拼进 LIKE：sqlmap 时间盲注拖库](web-generic-sqli-docsys-getuserlist-mybatis-like.md) | verified | medium | 2026-11-08 |
| [DTcms MSSQL 堆叠注入插入管理员：复用安装 SQL 中 admin888 的哈希与 salt，登录后台改上传类型传哥斯拉马](web-generic-sqli-dtcms-stacked-insert-admin-installer-hash-upload-getshell.md) | verified | high | 2026-11-15 |
| [DTStack Taier ConsoleController.listNames 的 jobName 参数经 MyBatis ${} 拼接导致 SQL 注入（CVE-2024-41579）](web-generic-sqli-taier-console-listnames-jobname.md) | verified | medium | 2026-11-09 |
| [DuomiCMS 3.0 前台 ajax.php addfav 的 uid SQL 注入：GPC 变量注册使 uid 无引号拼接；CheckSql 把成对单引号间内容掩成 $s$ 检测却返回原 $db_string，子查询夹在两个 \' 间即绕过；addslashes 转义引号用反引号包成 `\'`.``.vid 保持语法，配 extractvalue 报错注入读管理员哈希](web-generic-sqli-duomicms-ajax-addfav-uid-checksql-clean-bypass.md) | verified | high | 2026-12-20 |
| [DWR 报文体里的注入点：payload 放在 c0-param0 的类型前缀之后，其余字段保持合法](web-generic-sqli-dwr-typed-param-injection-point.md) | verified | high | 2026-11-08 |
| [EcShop insert_ads 广告位 id/num 直接拼接 SQL：Referer 序列化数组注入 updatexml 报错读管理员账号与 salt，登录后台再写马](web-generic-sqli-ecshop-insert-ads-referer-updatexml-admin-credential.md) | verified | medium | 2026-11-20 |
| [eDoc Easy Tables table-id 直接拼进表名：同参数两处拼接、SLEEP 被执行两次的时间盲注（CVE-2025-22519）](web-generic-sqli-wordpress-edoc-easy-tables-table-id-double-splice.md) | verified | high | 2026-11-08 |
| [edu 就业系统统计查询 otherQuery 参数 SQL 注入：Oracle 后端 sqlmap 获取交互式 SQL shell](web-generic-sqli-edu-employment-otherquery-oracle-sql-shell.md) | verified | medium | 2026-11-07 |
| [EIS 办公平台 Down.aspx i 参数直拼 main_id：前台 MSSQL 延时注入](web-generic-sqli-eis-down-aspx-i-param-mssql.md) | verified | high | 2026-11-05 |
| [EIS 办公平台 Notify.asmx getTodo：targets.LoginName 直拼 SQL 并打通 xp_cmdshell](web-generic-sqli-eis-notify-asmx-loginname-xp-cmdshell.md) | verified | high | 2026-11-05 |
| [emlog 6.0 后台 tag.php 删除标签：tag 数组下标未过滤先拼 getBlogIdsFromTagId 的 SELECT tid，updatexml 报错注入（DELETE 同样可注入）](web-generic-sqli-emlog-admin-tag-delete-numeric-array-key.md) | verified | high | 2026-12-09 |
| [emlog 6.0 后台 widgets.php 保存组件排序：序列化数组被单引号包裹直插 UPDATE option_value，闭合引号报错注入](web-generic-sqli-emlog-admin-widgets-option-value-serialize-breakout.md) | verified | high | 2026-12-09 |
| [emlog pro 后台 user.php getUsers() LIKE 拼接 SQL 注入（CVE-2023-39121）](web-generic-sqli-emlog-admin-getusers-like-concat.md) | verified | medium | 2026-11-12 |
| [escapeQuotes 把单引号双写：payload 用反斜杠吃掉双写中的一个引号，HQL 字符串闭合注入](web-generic-sqli-hql-backslash-quote-doubling-bypass.md) | verified | high | 2026-12-14 |
| [ESPCMS P8 Search.php 的 unserialize(stripslashes($_GET[attr_array])) 绕过全局 addslashes：反序列化出的数组键直接拼入 attrname/b.$key，未授权 SQL 注入（时间盲注）](web-generic-sqli-espcms-search-attr-array-unserialize-stripslashes.md) | verified | high | 2026-12-17 |
| [Excel/CSV 导出接口 name 参数 LIKE 拼接 SQL 注入：登录后 sqlmap -r 直接打导出请求](web-generic-sqli-excel-export-name-like-concat.md) | verified | high | 2026-12-11 |
| [exp(710-条件) 溢出与否做布尔盲注 oracle：WAF 下反斜杠闭合 + rlike 十六进制正则滚动爆破（Hatenum 题解）](web-generic-sqli-mysql-exp-710-boolean-oracle.md) | verified | high | 2026-11-17 |
| [EyouCMS 前台会员投稿标记参数 ZXljbXM 解锁自定义字段控制器：yanse 等字段参数未过滤导致 SQL 注入](web-generic-sqli-eyoucms-url-screen-var-member-custom-field-yanse.md) | verified | medium | 2026-12-14 |
| [FastAdmin 后台 Ajax::weigh 排序接口 table 参数直接拼进 FROM：任意登录管理员报错/时间盲注读 fa_admin 表（<= V1.0.0.20191212_beta）](web-generic-sqli-fastadmin-ajax-weigh-table-param-injection.md) | verified | high | 2026-11-20 |
| [FastCMS 0.1.5 文章列表 orderBy 参数注入：MyBatis-Plus orderByDesc 拼入 ${ew.customSqlSegment}](web-generic-sqli-fastcms-article-list-orderby-injection.md) | verified | high | 2026-11-05 |
| [FE 系统 JDBC 拼接 SQL 注入：treeXml.jsp menuName 与 editflow_manager.jsp GUID 直入 WHERE](web-generic-sqli-fe-system-jdbc-concat-treexml-editflow.md) | verified | high | 2026-11-05 |
| [FilePress 分享列表 order 参数 ORDER BY 时间盲注：邻近参数漏加白名单（CVE-2026-8133）](web-generic-sqli-filepress-order-orderby-time-blind.md) | verified | high | 2026-11-05 |
| [finfo 文件类型识别结果拼接 SQL 注入：伪造文件头让 libmagic 输出可控单引号，SQLite ATTACH 落 PHP webshell](web-generic-sqli-finfo-filetype-quote-injection.md) | verified | medium | 2026-12-14 |
| [FortiWeb Fabric Connector 预认证 SQL 注入：Bearer token 注入 MySQL INTO OUTFILE 写 .pth 触发 root RCE（CVE-2025-25257）](web-generic-sqli-fortiweb-fabric-bearer-outfile-pth-rce.md) | verified | medium | 2026-11-06 |
| [ForU CMS arr_insert/arr_update 参数值仅做关键字替换不转义引号：INSERT/UPDATE 值拼接闭合堆叠注入](web-generic-sqli-foru-cms-arr-insert-value-filter-no-quote-escape.md) | verified | high | 2026-11-21 |
| [FrontAccounting 作废交易二次 SQL 注入：grn_batch.reference 列截断留下悬空反斜杠逃逸 find_refline_id 的引号，filterType 以数字前缀同时绕过 PHP switch 与 MySQL 隐式转整型](web-generic-sqli-frontaccounting-void-transaction-reference-truncation-backslash.md) | verified | high | 2026-12-18 |
| [GBK 宽字节注入：%df 与转义反斜杠合成汉字，让单引号重新逃逸](web-generic-sqli-gbk-wide-byte-escape-bypass.md) | verified | high | 2026-11-05 |
| [GEO my WordPress 4.5.4 未授权 SQL 注入：经纬度参数直接拼进 BETWEEN 的时间盲注](web-generic-sqli-geo-my-wordpress-boundary-time-blind.md) | verified | high | 2026-11-05 |
| [GraphQL filter 参数直接拼进 SQL WHERE：单引号报错回显完整语句，sqlmap 用 JSON body 跑出全部表](web-generic-sqli-graphql-filter-parameter-injection.md) | verified | high | 2026-11-11 |
| [Hibernate 6.x HQL `sql()` 函数逃逸：把原生 SQL 片段无引号嵌入生成语句，闭合后 UNION 读任意表](web-generic-sqli-hibernate-hql-sql-function-escape.md) | verified | high | 2026-11-07 |
| [Hibernate HQL `function()` 关键字逃逸：第一参数被当函数名拼接，5.x/6.x 通用地注入原生 SQL](web-generic-sqli-hibernate-hql-function-keyword-escape.md) | verified | high | 2026-11-07 |
| [Hibernate HQL 与原生 SQL 拼接注入：createQuery/createNativeQuery 及命名查询 replace 陷阱](web-generic-sqli-hibernate-hql-native-query-injection.md) | verified | medium | 2026-11-04 |
| [Hibernate HQL 反斜杠转义差异逃逸：用 `\'` 让 HQL 当普通字符、MySQL 当转义符，闭合字符串并 UNION 注入](web-generic-sqli-hibernate-hql-backslash-escape-union.md) | verified | high | 2026-11-07 |
| [Hibernate HQL 拼接注入绕过 replaceAll 过滤：换行 %0A 顶替空格、用大于号顶替被删的等号，完成登录绕过与布尔盲注](web-generic-sqli-hql-newline-gt-bypass-replaceall-filter.md) | verified | high | 2026-12-21 |
| [HSQLDB SQL 注入实战：LOAD_FILE 路径带出与 REGEXP_REPLACE 非法 flags 报错注入、system_users UNION、DECODE 布尔盲注、REGEXP_MATCHES ReDoS 延时与默认堆叠调用 Java 方法](web-generic-sqli-hsqldb-error-union-decode-time-stacked.md) | verified | high | 2026-11-18 |
| [HTTP 分割注入：用户名传 'or extractvalue /*、密码传 */(1,concat(0x5c,(select database()))) or '，跨参数 /**/ 注释掉 ' and password='](web-generic-sqli-http-split-comment-extractvalue-cross-param.md) | verified | medium | 2026-12-15 |
| [HTTP 请求头作为 SQL 注入点：GET/POST 被过滤后的 User-Agent、X-Forwarded-For、Cookie、Referer 注入](web-generic-sqli-http-header-injection.md) | verified | medium | 2026-11-05 |
| [IBOS 工作汇报列表 keyword.subject 拼接 LIKE：Yii 异常页回显 updatexml 报错注入](web-generic-sqli-ibos-report-getlist-keyword-updatexml.md) | verified | high | 2026-11-13 |
| [IBOS 文件柜下载 fid 参数进入 CDbCommand where 拼接：updatexml 报错注入回显库名](web-generic-sqli-ibos-file-company-ajaxent-fid-updatexml.md) | verified | high | 2026-11-13 |
| [IF、SLEEP、AND、OR 被过滤时的 SQL 盲注替代原语](web-generic-sqli-blind-filter-bypass-functions.md) | verified | high | 2026-11-05 |
| [IIS+ASP.NET 下 MSSQL 注入 WAF 绕过：同名参数逗号拼接吞注释、函数名与括号间注释、限定符点两侧空白](web-generic-sqli-mssql-hpp-comma-swallow-waf-bypass.md) | verified | medium | 2026-12-14 |
| [ImpressCMS PHP_SELF 路径段进 getByDirname 查询：/modules/ 后的目录名未过滤导致路径型 SQL 注入](web-generic-sqli-impresscms-php-self-module-dirname.md) | verified | high | 2026-12-13 |
| [InfluxDB Flux 注入：闭合查询 + yield 多语句 + die() 报错外带爆破 bucket 名/字段/值](web-generic-sqli-influxdb-flux-die-error-exfil.md) | verified | high | 2026-11-12 |
| [information_schema 被 WAF 过滤时的布尔盲注替代：用 schema_auto_increment_columns.tables 取表名，配合 /**/ 代空格与 like 代等号](web-generic-sqli-schema-auto-increment-columns-information-bypass.md) | verified | medium | 2026-11-08 |
| [information_schema 被过滤时的同表注入：polygon(列名) 触发 ERROR 1367 在报错里带出 库.表.列 名](web-generic-sqli-mysql-polygon-error-1367-database-table-column-leak.md) | verified | medium | 2026-12-18 |
| [INSERT 注入无结果集时把函数结果写进可见字段再回读：新增分类处 database() 落库后列表显示库名](web-generic-sqli-insert-visible-field-function-readback.md) | verified | high | 2026-11-09 |
| [INSERT 注入组合：转义用户名尾部反斜杠使 `'$user'` 闭合引号失效，把 XFF(ip) 字段抬进 SQL 语法层；WAF 只拦单引号/反斜杠时改用双引号字符串，多行 INSERT 把子查询结果写进已知用户行后经列表截断逐段回读](web-generic-sqli-insert-username-backslash-escape-shift-xff-double-quote-subquery-readback.md) | verified | medium | 2026-12-21 |
| [INSERT 相邻双可控参数 + 反斜杠吞引号：单引号被 ENT_QUOTES 实体化且反斜杠未被过滤时的注入构造](web-generic-sqli-insert-adjacent-params-backslash-quote-swallow.md) | verified | high | 2026-12-14 |
| [Interspire Email Marketer 后台 dynamiccontenttags 编辑 id 参数 SQL 注入：4 列 UNION 回显在表单字段 value，用 %75nion 单字符 URL 编码绕过只查原始串的关键词过滤](web-generic-sqli-interspire-dynamiccontenttags-edit-id-union.md) | verified | high | 2026-12-20 |
| [inxedu 后台文章批量删除 articleId 数组拼接进 MyBatis ${}：IN 子句 SQL 注入（sqlmap 布尔/报错/时间盲注）](web-generic-sqli-inxedu-article-delete-mybatis-dollar-in.md) | verified | high | 2026-11-12 |
| [J2eeFAST /bpm/procdef/list 的 sql_filter 未经过 DataFilter 切面：${sql_filter} 直接拼接导致 ORDER BY/WHERE 注入](web-generic-sqli-j2eefast-sql-filter-procdef.md) | verified | medium | 2026-11-05 |
| [Java MongoDB 查询字符串拼接注入：username/password 直拼 JSON 后 JSON.parse 进 find，$regex 前缀盲注爆 32 位随机密码](web-generic-sqli-mongodb-java-json-concat-regex-blind.md) | verified | high | 2026-11-08 |
| [Java Servlet accountid 参数直拼 SQL 导致布尔盲注（CRM 头像保存接口）](web-generic-sqli-java-servlet-accountid-concat-boolean.md) | verified | medium | 2026-11-05 |
| [Java Servlet 教务系统 JDBC Statement 拼接：check_login 用 admin'or 1=1# 登录绕过，同类 DAO 里 checkAccount/findWithId/findWithName/deleteStudent 六处共用一套未过滤拼接](web-generic-sqli-java-jdbc-statement-login-concat-multi-dao.md) | verified | high | 2026-12-12 |
| [JDBC/MyBatis 标识符位置注入：表名与 ORDER BY 列名无法预编译时的拼接注入](web-generic-sqli-java-identifier-table-order-by-injection.md) | verified | high | 2026-11-04 |
| [JEEWMS 动态报表 graphReportController.do datagridGraph 的 store_code 参数 SQL 注入（CVE-2025-0392）：查询项值直接拼进 WHERE，sqlmap 报错注入读出库名](web-generic-sqli-jeewms-graphreport-datagridgraph-store-code.md) | verified | high | 2026-12-10 |
| [jfinal cms 列表接口 form.orderColumn 拼进 order by：报错注入 extractvalue 回显数据库口令](web-generic-sqli-jfinalcms-baseform-orderby-extractvalue.md) | verified | high | 2026-11-08 |
| [JFinalCMS 后台 Admin.findPage：name/username 拼接 LIKE filterSql 交给 paginate 的 SQL 注入](web-generic-sqli-jfinalcms-admin-findpage-like-filter-concat.md) | verified | high | 2026-11-12 |
| [JHSoft OA AddressImportPub.aspx 把 XML 节点值拼进 INSERT：通讯录导入 SQL 注入](web-generic-sqli-jhsoft-addressimportpub-xml-node-concat.md) | verified | medium | 2026-11-07 |
| [JHSoft OA HomeService.asmx GetHomeInfo 的 userID 经 GetUserSex 直拼 SQL：时间盲注](web-generic-sqli-jhsoft-homeservice-getuserinfo-getusersex.md) | verified | medium | 2026-11-07 |
| [JHSoft OA IncentivePlanFulfill.aspx 的 IncentiveID/TVersion 直拼 MSSQL：延时注入](web-generic-sqli-jhsoft-incentiveplan-fulfill-incentiveid-version.md) | verified | high | 2026-11-07 |
| [JHSoft OA TaskTreeJSON.aspx 的 id 参数经 InitTaskTree 拼进任务树查询：SQL 注入审计线索](web-generic-sqli-jhsoft-tasktreejson-id-concat.md) | verified | low | 2026-11-07 |
| [jshERP 未授权注册 + ORDER BY 注入：safeSqlParse 删除关键字后用 extractvalue 盲注 load_file 读文件](web-generic-sqli-jsherp-orderby-extractvalue-loadfile.md) | verified | high | 2026-11-05 |
| [JSON 参数 SQL 注入绕 WAF：json_decode 把 \f \n \r \t、\u0009-\u000D、\u0020、\u002B 解码成 MySQL 分隔符，\/ 解码成 / 使 \/**\/ 还原 /**/，绕过只拦明文空格与 /**/ 的 WAF](web-generic-sqli-json-decode-escape-mysql-separator-waf-bypass.md) | verified | medium | 2026-12-22 |
| [JSON 对象字段拼进 where 条件的报错注入：SQL Server 类型转换错误回显 CRM_LoginUser 口令密文，再用硬编码 -13+XOR 可逆混淆还原管理员明文密码](web-generic-sqli-json-data-name-where-error-injection-xor-password-decrypt.md) | verified | high | 2026-12-13 |
| [JSON 条件构造器直接拼接 colName/colValue：ThemeUtil.whereSql 生成 MyBatis ${} 注入片段](web-generic-sqli-json-where-builder-colname-colvalue.md) | verified | medium | 2026-11-05 |
| [JSON 注入点把 Content-Type 从 application/json 改为 application/text：WAF 不解析请求体跳过 SQLi 检测，后端仍按 JSON 解析](web-generic-sqli-json-content-type-downgrade-waf-bypass.md) | verified | high | 2026-11-21 |
| [JSON 登录接口 MongoDB 操作符注入：username=admin 且 password={"$ne":"1"} 令查询恒真命中任意用户绕过登录](web-generic-sqli-mongodb-json-login-ne-operator-bypass.md) | verified | high | 2026-12-17 |
| [JSON 请求体 SQL 注入的 Unicode 转义绕过：\\u27 让单引号到达 MSSQL，sqlmap charunicodeescape 转义后拖库](web-generic-sqli-json-unicode-escape-charunicodeescape-mssql.md) | verified | high | 2026-11-12 |
| [json-sql 查询构造器把条件对象的 cast/alias 当原始 SQL 片段拼接：对象条件注入改变 SQL 语句](web-generic-sqli-json-sql-cast-alias-raw-fragment-injection.md) | verified | medium | 2026-12-14 |
| [KKCMS 数字型参数未加引号使 addslashes 失效：前台 vlist 的 c_id、后台会员组 id 与全后台删除 del 均可 SQL 注入](web-generic-sqli-kkcms-numeric-cid-id-del-injection.md) | verified | high | 2026-12-13 |
| [Laravel 注册用户名二次注入：Auth::user()->name 直接字符串拼进 DB::select 原生 SQL](web-generic-sqli-laravel-db-select-auth-user-name-second-order.md) | verified | high | 2026-12-20 |
| [LearnDash PayPal IPN 把请求字段名写入 postmeta，meta_key 后缀再拼进 ID IN(...)：特制字段名落地 wp_postmeta 的未认证二阶 SQL 注入（CVE-2020-6009）](web-generic-sqli-learndash-ipn-postmeta-key-second-order.md) | verified | medium | 2026-12-13 |
| [LFCMS randMovie 模型把 limit/category 直接拼进 M()->query 原生 SQL：前台时间盲注拿数据库用户](web-generic-sqli-lfcms-ajax-randmovie-limit-category-concat.md) | verified | high | 2026-11-22 |
| [libinjection 语义分析通用绕过：`-- %a%0aunion select...` 让检测端把编码换行当注释、实际解码后换行闭合注释执行 UNION（指纹 SC 不在库中）](web-generic-sqli-libinjection-eol-comment-encoded-newline-fingerprint-bypass.md) | verified | high | 2026-11-21 |
| [LIKE 通配符未转义：real_escape_string 后搜索条件被 _%_ 扩大导致全表泄露](web-generic-sqli-like-wildcard-metacharacter-data-exposure.md) | verified | high | 2026-11-05 |
| [LIMIT 数量位行数盲注：PostgreSQL 下把 ascii(substr(...)) 放进 LIMIT，用返回行数编码字符 ASCII 值](web-generic-sqli-limit-clause-rowcount-ascii-blind.md) | verified | high | 2026-12-15 |
| [LiveZilla functions.internal.build.inc.php 的 p_dt_s_d 直接拼进 ORDER BY 排序方向：工单列表多组 q_sort 的 SQL 注入](web-generic-sqli-livezilla-p-dt-s-d-order-by.md) | verified | medium | 2026-12-15 |
| [LiveZilla Server ≤8.0.1.0 server.php p_ext_rse 时间盲注：RealEscape 过滤但 SQL 未加引号，无引号子查询 if(substr(...),sleep) 注入](web-generic-sqli-livezilla-p-ext-rse-blind-subquery.md) | verified | medium | 2026-12-15 |
| [ljcms 前台订单页 orderpay 的 id 直接拼进 SQL：注册用户 union select 读 8cms_admin 密码](web-generic-sqli-ljcms-user-orderpay-ordernum-id-injection.md) | verified | high | 2026-11-17 |
| [LlamaIndex DuckDBRetriever match_bm25 SQL 注入 + shellfs 管道执行命令（CVE-2024-11958）](web-generic-sqli-llamaindex-duckdb-shellfs-rce.md) | verified | high | 2026-11-06 |
| [LlamaIndex DuckDBVectorStore ref_doc_id SQL 注入：堆叠 COPY 任意文件读写与潜在 RCE（CVE-2025-1750）](web-generic-sqli-llamaindex-duckdb-refdocid-copy-file-rce.md) | verified | medium | 2026-11-06 |
| [lmxcms 1.4 前台 Tags name 报错注入：updatexml 经页面回显，双重 URL 编码绕过安全狗后 sqlmap chardoubleencode 拖库](web-generic-sqli-lmxcms-tags-name-error-double-urlencode-safedog.md) | verified | high | 2026-12-11 |
| [lmxcms 前台搜索 remen 数字型注入：if(ascii(substr(...))) 布尔条件 + 响应长度 oracle 盲注拖库](web-generic-sqli-lmxcms-search-remen-boolean-length-blind.md) | verified | high | 2026-11-15 |
| [lmxcms 前台留言 INSERT 列名注入：只过滤值不过滤键，构造 time,ischeck)VALUES(...);# 注释掉后续 SQL](web-generic-sqli-lmxcms-insert-column-key-values-injection.md) | verified | high | 2026-11-15 |
| [lmxcms 后台采集节点 name/content 值拼接 INSERT：updatexml 报错注入回显库名/用户，报错页还可转 XSS](web-generic-sqli-lmxcms-acquisi-insert-value-error-injection.md) | verified | high | 2026-11-16 |
| [load_file 文件存在性探测：报错注入回显 isnull(LOAD_FILE(path)) 的 0/1，配合 Burp 批量 fuzz 敏感文件路径](web-generic-sqli-isnull-load-file-file-existence-oracle.md) | verified | medium | 2026-12-15 |
| [LuckyFrameWeb 部门编辑把 ancestors 写入后再拼进 IN (${ancestors})：条件可达的二级 SQL 注入](web-generic-sqli-luckyframeweb-ancestors-in-clause.md) | verified | medium | 2026-11-05 |
| [LyLme Spage get_real_ip 信任 Client-Ip 头拼 INSERT：验证码 NULL 绕过 + exp(999) 时间盲注读后台明文口令（CVE-2023-45951）](web-generic-sqli-lylme-client-ip-insert-timeblind.md) | verified | high | 2026-11-13 |
| [Magento prepareSqlCondition from/to 条件构建缺陷：quoteInto 全量替换 ? 把 to 值挤出引号，前台 synchronize 未授权 SQL 盲注](web-generic-sqli-magento-preparesqlcondition-from-to-placeholder-sqli.md) | verified | high | 2026-12-17 |
| [MantisBT <= 2.24.3 SOAP mc_project_get_users 的 access 参数 SQL 注入：UNION 逐字符盲取全站用户口令哈希（CVE-2020-28413）](web-generic-sqli-mantisbt-soap-mc-project-get-users-access-union.md) | verified | high | 2026-11-15 |
| [MariaDB EXECUTE IMMEDIATE + FROM_BASE64 动态 SQL：绕过 select/create/insert 等关键字黑名单建表](web-generic-sqli-mariadb-execute-immediate-base64-blacklist-bypass.md) | verified | high | 2026-11-14 |
| [MCMS /ms/mdiy/formData/queryData.do orderBy 参数 Mybatis ${} 注入（空格过滤可绕过）](web-generic-sqli-mcms-formdata-querydata-orderby.md) | verified | high | 2026-11-08 |
| [MCMS 5.2.4 /mdiy/dict/listExcludeApp orderBy 参数直拼 ${}：未授权 ORDER BY 注入 updatexml 报错注入](web-generic-sqli-mcms-mdiy-dict-orderby-injection.md) | verified | medium | 2026-11-07 |
| [MCMS 5.3.1 自定义模型导入 importModel 的 sql 字段只黑名单 7 个关键字：RENAME/CREATE/REPLACE 未拦截导致任意 SQL 执行](web-generic-sqli-mcms-importmodel-sql-keyword-blacklist-bypass.md) | verified | high | 2026-11-11 |
| [MCMS BaseEntity.sqlWhere 解析成 sqlWhereList 后，IBaseDao.sqlWhere 片段把 ${item.field} 拼进 SQL 造成注入](web-generic-sqli-mcms-sqlwherelist-field-include.md) | verified | medium | 2026-11-10 |
| [MCMS ICategoryDao.xml 的 queryChildren 把 ${id} 拼进 find_in_set：CategoryAction#update 的 @ModelAttribute 实体 id 可注入](web-generic-sqli-mcms-category-querychildren-id-injection.md) | verified | high | 2026-12-13 |
| [MCMS 内容列表 categoryId 直接拼进 IContentDao.xml query 的 ${categoryId}，POST 参数可报错注入](web-generic-sqli-mcms-content-categoryid-query.md) | verified | high | 2026-11-10 |
| [MCMS 校验接口 fieldName 作为 MyBatis ${key} 拼进 SQL：/ms/mdiy/page/verify.do → validated → queryBySQL 注入](web-generic-sqli-mcms-querybysql-wheres-key-fieldname.md) | verified | high | 2026-11-10 |
| [MES getHqlAppend 拼接 siteName/userName/menuName 导致 HQL 注入（findMessages/findImages/menuManager）](web-generic-sqli-mes-hql-append-find-actions.md) | verified | high | 2026-11-05 |
| [MetaCRM mcc_login.jsp workerid 参数拼接 SQL 注入（MSSQL WAITFOR DELAY 时间盲注）](web-generic-sqli-crm-mcc-login-workerid-time-blind.md) | verified | high | 2026-11-07 |
| [Meteor 公开 method 的 NoSQL 盲注：users.count 把客户端 filter 直接交给 Meteor.users.find(filter).count()，用 $regex 前缀逐字符盲注枚举用户字段](web-generic-sqli-meteor-method-exposed-regex-nosql-blind-injection.md) | verified | high | 2026-12-15 |
| [MetInfo 6.2.0 加密参数绕过全局过滤 + is_email 正则缺起始锚点：找回密码 p 参数 SQL 注入](web-generic-sqli-metinfo-authcode-encrypted-param-unanchored-email.md) | verified | high | 2026-12-14 |
| [MetInfo 7.5.0 后台 parameter 两处 SQL 注入：doDelParas 的 id[] 与 doparasave 的 module 直拼](web-generic-sqli-metinfo-parameter-admin-two-point.md) | verified | high | 2026-11-16 |
| [MetInfo 7.6 前台 search/para Base64 JSON 未授权 SQL 注入](web-generic-sqli-metinfo-search-para-base64-blind.md) | verified | high | 2026-11-04 |
| [MetInfo <=6.1.3 前台 SQL 注入：会员接口 member/basic.php?a=dosafety_emailadd 的 p 参数经 authcode 解密后拼入 get_user_by_emailid 邮箱查询，借 config_safe.php 泄露的 net_webkeys 自加密 payload 做时间盲注](web-generic-sqli-metinfo-member-emailadd-authcode-p-time-blind.md) | verified | high | 2026-12-17 |
| [mkcms 激活与注册入口 stripslashes(trim()) 还原参数：安全问题字段联合回显注入与用户名布尔盲注](web-generic-sqli-mkcms-ucenter-stripslashes-active-reg.md) | verified | high | 2026-11-16 |
| [MongoDB $expr/$function 盲注：登录接口字符串插值 JSON.parse 注入查询操作符，绕过仅查 $where 的黑名单与 class-validator 逐字符爆管理员口令](web-generic-sqli-mongodb-expr-function-json-injection-blind.md) | verified | medium | 2026-11-11 |
| [MongoDB $where JavaScript 注入：闭合拼接的 JS 片段绕过登录并用 tojson 导出集合与文档](web-generic-sqli-mongodb-where-javascript-injection.md) | verified | high | 2026-11-10 |
| [MongoDB 优惠券校验 JSON 操作符注入：删除引号提交 $ne 对象领取任意优惠券](web-generic-sqli-mongodb-coupon-json-operator-bypass.md) | verified | high | 2026-11-15 |
| [MRCMS DaoEngine.deleteByIds 将 ids 直接拼接进 delete 语句：后台各删除功能点通用 SQL 注入](web-generic-sqli-mrcms-daoengine-deletebyids-ids-concat.md) | verified | high | 2026-12-13 |
| [MSSQL 100 字符长度限制注入：having 1=1 报错拿首个表.列，递归 group by 枚举全部列，top 1 类型转换取值](web-generic-sqli-mssql-having-group-by-length-limit-100.md) | verified | high | 2026-11-17 |
| [MSSQL Jet OLEDB 沙盒逃逸：关闭 SandBoxMode 后用 OpenRowSet 调 Access Shell 函数执行命令](web-generic-sqli-mssql-jet-oledb-sandbox-openrowset-command.md) | verified | medium | 2026-11-15 |
| [MSSQL OLE 复制 IIS 配置覆盖自定义 404 错误页：请求不存在的页面让 IIS 回显 applicationHost.config/metabase.xml，泄露站点 physicalPath 绝对路径](web-generic-sqli-mssql-iis-404-error-page-config-copy-physicalpath.md) | verified | medium | 2026-11-18 |
| [MSSQL OLE 自动化 ADODB.Stream 直接把 T-SQL 中的 HEX 载荷写成磁盘文件：sp_OACreate CLSID {00000566-0000-0010-8000-00AA006D2EA4} + Write 0x4D5A… + SaveToFile 覆盖写](web-generic-sqli-mssql-ole-adodb-stream-hex-direct-file-write.md) | verified | medium | 2026-12-21 |
| [MSSQL OLE 自动化 XMLHTTP + ADODB.Stream：xp_cmdshell 不可用时远程下载文件并写入 Web 目录落地 webshell](web-generic-sqli-mssql-ole-xmlhttp-adodb-stream-webshell-download.md) | verified | medium | 2026-11-16 |
| [MSSQL OLE 自动化多 COM 对象写 VBS 下载器：Scripting.FileSystemObject 逐行写 c:\401.vbs（Msxml2.XMLHTTP + ADODB.Stream 下载 exe，wscript.sleep 后 ws.Run 隐藏启动），WScript.Shell Run 执行](web-generic-sqli-mssql-ole-fso-vbs-downloader-wscript-shell-run.md) | verified | medium | 2026-12-21 |
| [MSSQL SQL Agent 作业 CMDEXEC 投递：msdb 的 sp_add_job / sp_add_jobstep / sp_add_jobserver / sp_start_job 让 Agent 服务账户跑 cmd /c 逐行 echo 写 FTP 脚本、ftp -s 下载并 start exe（作业留存可作持久化）](web-generic-sqli-mssql-agent-job-cmdexec-ftp-download.md) | verified | medium | 2026-12-21 |
| [MSSQL xp_servicecontrol 服务控制：'stop','sharedaccess' 停 ICS 关闭 Windows 防火墙，'start','SQLSERVERAGENT' 启动 SQL Server 代理以运行攻击作业](web-generic-sqli-mssql-xp-servicecontrol-sharedaccess-agent.md) | verified | high | 2026-12-21 |
| [MSSQL 单请求拖全表：FOR JSON AUTO 把结果集聚合成一行 JSON（UNION 与报错两种通道）](web-generic-sqli-mssql-for-json-auto-single-query-dump.md) | verified | high | 2026-11-20 |
| [MSSQL 堆叠注入 OPENDATASOURCE 跨库查询外带（反弹注入）：INSERT INTO OPENDATASOURCE(...).<db>.dbo.<表> SELECT 把库内数据推入攻击者自建 SQL Server 接收表](web-generic-sqli-mssql-stacked-opendatasource-oob-exfil.md) | verified | high | 2026-12-15 |
| [MSSQL 报错注入「出库不出表」误区：注入点在 or a.xxxcode='<input>' 字符串里（注释符无效，须 ' and (子查询)>0 and '1'='1 闭合整个表达式）；AND 连接时 ID 不存在则 0 短路不求值——改 OR 或先用搜索引擎社到存在的 ID，再借 >0 的 nvarchar→int 转换报错爆库/表/字段](web-generic-sqli-mssql-or-condition-and-short-circuit-id-exist-error-extraction.md) | verified | medium | 2026-12-20 |
| [MSSQL 报错注入一条语句批量拖库：convert(int, stuff((select quotename(...) ... for xml path('')),1,0,'')) 把整个结果集塞进错误信息](web-generic-sqli-mssql-error-stuff-quotename-batch-dump.md) | verified | high | 2026-11-17 |
| [MSSQL 报错注入替代向量：把被 WAF 拦的表达式塞进函数参数或返回值触发 int 转换错误回显](web-generic-sqli-mssql-function-arg-cast-error-waf-vector.md) | verified | high | 2026-11-20 |
| [MSSQL 无回显不出网盲执行回读：sp_oacreate/xp_cmdshell 输出重定向到文件 + BULK INSERT 导入表 + 注入查询外带](web-generic-sqli-mssql-noecho-command-output-bulkinsert-readback.md) | verified | high | 2026-11-16 |
| [MSSQL 无回显注入：xp_cmdshell for /r 定位 Web 绝对路径，表暂存输出并用 UNICODE 二段提取中文路径](web-generic-sqli-mssql-xpcmdshell-for-r-path-discovery-unicode-table.md) | verified | high | 2026-11-15 |
| [MSSQL 无堆叠盲注 DNS 带外：fn_xe_file_target_read_file / fn_trace_gettable 的 UNC 路径外带数据](web-generic-sqli-mssql-dns-oob-fn-xe-trace-file-unc.md) | verified | high | 2026-11-20 |
| [MSSQL 无引号无等号表名枚举：TOP 计数 + NOT IN 信息模式子查询分页，Burp Intruder Grep-Extract 去重](web-generic-sqli-mssql-top-not-in-information-schema-enumeration.md) | verified | medium | 2026-11-21 |
| [MSSQL 注入 WAF 绕过：Unicode 空白 U+0085/U+00A0 替代空格（附 0x/0e 前缀粘连与点号分隔）](web-generic-sqli-mssql-waf-unicode-whitespace-token-bypass.md) | verified | medium | 2026-11-20 |
| [MSSQL 注入中读取当前执行 SQL：sys.dm_exec_requests 联查 dm_exec_sql_text 还原原查询](web-generic-sqli-mssql-dmv-current-query-read.md) | verified | high | 2026-11-20 |
| [MSSQL 注入无堆叠也能写管理员：用 IF 语句把 INSERT/UPDATE 续在原 SELECT 后面](web-generic-sqli-mssql-if-conditional-insert-update-admin.md) | verified | high | 2026-11-15 |
| [MSSQL 注入点确认 sysadmin 后开 xp_cmdshell：create table temp + insert into temp exec xp_cmdshell 捕获命令输出，for xml auto + substring 读回；ping 测出网后用 xp_cmdshell 调 PowerShell 加载 nishang Invoke-PowerShellTcp / Invoke-Shellcode 反弹 meterpreter](web-generic-sqli-mssql-xp-cmdshell-temp-table-for-xml-auto-readback-powershell-reverse.md) | verified | medium | 2026-12-22 |
| [MSSQL 注入绕过 select…from 正则 WAF：用科学计数法把 E 粘在 from 前（14Efrom）](web-generic-sqli-mssql-scientific-notation-efrom-waf-bypass.md) | verified | high | 2026-11-15 |
| [MSSQL 痕迹抑制：sp_configure 关掉 default trace enabled 后，用 fn_trace_getinfo(default) 取 max(traceid) 循环 sp_trace_setstatus @i,0 停止全部 trace](web-generic-sqli-mssql-default-trace-disable-sp-trace-setstatus.md) | verified | high | 2026-12-21 |
| [MSSQL 登录框 WAF 拦 or 1=1 时的表达式拼接绕过：'+str(1/1)+' 探测与 str(1/(x-N)) 除零报错盲注出 user](web-generic-sqli-mssql-login-str-divzero-expression-waf-bypass.md) | verified | high | 2026-12-10 |
| [MSSQL 盲注 DNS 带外：xp_dirtree 的 UNC 路径把查询结果（如 system_user）拼进主机名，SQL Server 解析 UNC 时经 DNS 带出数据](web-generic-sqli-mssql-xp-dirtree-dns-oob-exfil.md) | verified | medium | 2026-12-20 |
| [MSSQL 链接服务器 OPENQUERY 跨库打 MySQL：无回显时用 MySQL LOAD_FILE 的 UNC 路径做 DNS 带外取数](web-generic-sqli-mssql-linked-server-openquery-mysql-loadfile-unc-dns-oob.md) | verified | medium | 2026-12-22 |
| [MSSQL 长度受限时间盲注：WAITFOR DELAY 自带引号闭合原字符串，用 LIKE 通配符替代 SUBSTRING/ASCII](web-generic-sqli-mssql-waitfor-quote-reuse-like-length-limit.md) | verified | high | 2026-11-11 |
| [MSSQL 隐式类型转换报错注入绕过安全狗：用 ~ 按位取反构造负整数并把 ~1 放到比较左侧交换操作数](web-generic-sqli-mssql-bitnot-negation-type-error-safedog.md) | verified | medium | 2026-11-17 |
| [MSSQL 非 xp_cmdshell 写 Webshell：sp_makewebtask 与日志/差异备份](web-generic-sqli-mssql-backup-sp-makewebtask-webshell.md) | verified | medium | 2026-11-05 |
| [Msvod CMS 10 前台 cid 参数 SQL 注入（CVE-2018-14418）：先闭合括号再 extractvalue 报错回显，/images/lists 与 /video/lists 两个入口同源](web-generic-sqli-msvod-cid-parenthesis-extractvalue-cve-2018-14418.md) | verified | high | 2026-12-14 |
| [multipart Content-Disposition 转义引号 + 后置 name 覆盖：WAF 按 filename 误判为文件上传跳过正文检测，PHP 实际注册为普通 POST 参数](web-generic-sqli-waf-multipart-escaped-quote-file-part-name-override.md) | verified | medium | 2026-11-17 |
| [multipart 闭合边界后的游离 part：Go ParseMultipartForm 忽略、Django MultiPartParser 仍解析出 password，WAF 检查不到的 SQLi 字段](web-generic-sqli-multipart-trailing-part-after-closing-boundary.md) | verified | high | 2026-12-10 |
| [MyBatis ${sql} 整句直通 + Service 层字符串拼 SQL：地址簿 orderBy/sort 注入与账户列表检索参数拼接面](web-generic-sqli-mybatis-whole-sql-param-service-concat.md) | verified | medium | 2026-12-12 |
| [MyBatis Mapper 中 ${} 文本替换导致 SQL 注入：值、表名、ORDER BY、IN、LIKE 五类拼接点](web-generic-sqli-mybatis-dollar-brace-injection.md) | verified | high | 2026-11-04 |
| [MyBatis 全语句 ${sql} 拼接：审计搜索 ${ 定位 execute(@Param("sql")) 并从 Controller 透传到任意 SQL 查询](web-generic-sqli-mybatis-execute-sql-whole-statement-injection.md) | verified | high | 2026-11-11 |
| [MyBatis-Plus 条件构造器与分页插件 SQL 注入 sink 清单：apply/last/exists/having/orderBy/groupBy/inSql 与 PageHelper 排序](web-generic-sqli-mybatis-plus-wrapper-pagination-sink-inventory.md) | verified | high | 2026-11-15 |
| [MySQL 5.7 二次注入布尔盲注：or 被过滤时用 mysql.innodb_table_stats 枚举表名，session 用户名拼入 UPDATE 改密语句](web-generic-sqli-mysql-innodb-table-stats-second-order-blind.md) | verified | high | 2026-12-14 |
| [MySQL 8 TABLE 语句 + 元组字典序比较的二分布尔盲注：不依赖 select/列名/报错，按 information_schema 实际列数补齐常量逐字符还原库表字段](web-generic-sqli-mysql8-table-row-constructor-lexicographic-blind.md) | verified | medium | 2026-11-08 |
| [MySQL 8 VALUES ROW(...) 充当表值构造器：用 union values row(1,2,…) 试列数并直接占回显位，替代被过滤的 order by 与 select](web-generic-sqli-mysql8-values-row-column-count-union-probe.md) | verified | medium | 2026-11-08 |
| [MySQL 8 口令哈希提取与格式转换：SQL 把 mysql.user.authentication_string 拼成 $mysql$A$0005*<salt>*<hash> 后 hashcat -m 7401 爆破](web-generic-sqli-mysql8-caching-sha2-authentication-string-hashcat.md) | verified | medium | 2026-12-10 |
| [MySQL 8.0 TABLE 语句替代 SELECT + exp(710) 溢出报错：绕过 select 关键字过滤的无列名注入](web-generic-sqli-mysql8-table-keyword-exp-error-bypass.md) | verified | medium | 2026-11-06 |
| [MySQL exp() 溢出报错注入专题：exp(~(select)) 回显数据、@:= 一次 dump 全库表列与 Insert/Update 位置适配](web-generic-sqli-mysql-exp-error-injection-dump.md) | verified | high | 2026-11-17 |
| [MySQL False 注入：用隐式类型转换把字符串当 0，以算术/位运算在引号内构造恒真条件绕过过滤](web-generic-sqli-mysql-false-injection-implicit-cast-constant-true.md) | verified | high | 2026-11-16 |
| [MySQL floor(rand)+GROUP BY 报错注入的触发机制：虚表二次求值、种子序列与行数边界](web-generic-sqli-mysql-floor-rand-groupby-trigger-mechanics.md) | verified | high | 2026-12-14 |
| [MySQL GET_LOCK 跨会话锁等待延时注入：按 Web 连接布局（短/长会话、连接池、多Web共用库）构造锁竞争并绕过 sleep/BENCHMARK 拦截](web-generic-sqli-getlock-web-session-layout-waf-bypass.md) | verified | high | 2026-11-07 |
| [MySQL HANDLER 语句绕过 select/where 关键词黑名单：handler open + read first 直接取表行](web-generic-sqli-mysql-handler-open-read-select-blacklist-bypass.md) | verified | high | 2026-12-14 |
| [MySQL INSERT() 前缀截断盲注：substr/mid/left/right/ascii 被过滤时用 insert(str,i,255,'') 取前缀 + 字符串比较 + 登录异或布尔 oracle](web-generic-sqli-mysql-insert-function-prefix-blind.md) | verified | high | 2026-12-15 |
| [MySQL INSERT/UPDATE 型注入点的运算符取数：数值/字符列用按位或 | 或按位异或 ^ 把 hex(子查询) 并入插入值回显（超 bigint 上限用 substr 分段），时间盲注按 int/字符型选 and/or/xor/四则/位运算](web-generic-sqli-mysql-insert-update-bitwise-operator-echo-timeblind.md) | verified | high | 2026-12-21 |
| [MySQL INTO OUTFILE 写 Webshell 的分隔子句选型：SELECT 只有单字段时 FIELDS TERMINATED BY 不生效，改 LINES TERMINATED BY / LINES STARTING BY（LIMIT 后不能 UNION 也可用）](web-generic-sqli-mysql-outfile-lines-terminated-single-field-limit.md) | verified | high | 2026-12-21 |
| [MySQL INTO OUTFILE 写 WebShell 过杀软：把 base64 编码的 eval 载荷藏进上传图片，OUTFILE 只写一行 include 该图片的 PHP 存根](web-generic-sqli-mysql-outfile-webshell-av-image-include-stub.md) | verified | medium | 2026-12-22 |
| [MySQL INTO OUTFILE 文件名可控：LINES/FIELDS TERMINATED BY 注入写 Webshell](web-generic-sqli-mysql-outfile-filename-clause-injection.md) | verified | medium | 2026-11-05 |
| [MySQL LIKE 先于 = 结合：`x' like N#` 布尔判定、`like 列名` 探测列存在与字符串列万能密码](web-generic-sqli-mysql-like-precedence-boolean-universal-column-oracle.md) | verified | high | 2026-11-21 |
| [MySQL LIKE/%/IF/CASE 被过滤时的布尔盲注替代：locate/position/instr 子串匹配 + substring 定窗与 length 引导左右扩展爆破](web-generic-sqli-like-filtered-locate-position-instr-blind.md) | verified | high | 2026-12-16 |
| [MySQL LIMIT 位置注入：PROCEDURE ANALYSE 触发报错/延时](web-generic-sqli-mysql-limit-procedure-analyse.md) | verified | medium | 2026-11-05 |
| [MySQL LOAD_FILE(char(47)) 在 FreeBSD/SunOS 回显根目录列表：SQL 注入逐层列目录定位 Web 根](web-generic-sqli-mysql-load-file-root-directory-listing-freebsd.md) | verified | medium | 2026-11-16 |
| [MySQL Quine 在 REPLACE/@/CONCAT 被过滤时的构造：MAKE_SET(bits,...) + QUOTE(s) + 派生表列别名让查询结果等于输入](web-generic-sqli-make-set-quote-derived-table-quine.md) | verified | high | 2026-11-06 |
| [MySQL RLIKE 灾难性回溯时间盲注：concat(rpad(1,999999,'a')×16) 配 '(a.*)+…b' 正则，条件为真时 CPU 回溯延时数秒](web-generic-sqli-mysql-rlike-backtracking-time-blind.md) | verified | medium | 2026-12-15 |
| [MySQL slow_query_log 慢查询日志写 WebShell：log_queries_not_using_indexes 把含 PHP 代码的查询原文落盘到 Web 目录](web-generic-sqli-mysql-slow-query-log-webshell.md) | verified | high | 2026-11-12 |
| [MySQL SQL 注入写 WebShell：INTO OUTFILE、DUMPFILE 与 general_log 落盘](web-generic-sqli-mysql-outfile-general-log-webshell.md) | verified | high | 2026-11-05 |
| [MySQL Windows UDF 前提补齐：缺失 lib/plugin 目录时用 NTFS ADS `::$INDEX_ALLOCATION` 建目录，再 DUMPFILE 写 udf.dll](web-generic-sqli-mysql-windows-ntfs-ads-plugin-dir-create.md) | verified | high | 2026-11-14 |
| [MySQL 中 SELECT 与列表达式之间不写空白：紧邻一元运算符、字符串字面量、用户变量与花括号别名，绕过 select\s+ 与 select+函数 类 WAF 正则](web-generic-sqli-mysql-select-prefix-unary-literal-token-bypass.md) | verified | high | 2026-12-13 |
| [MySQL 列宽截断吃掉转义反斜杠对的一半：超长 1 字节且末尾为 \\ 的输入经转义合法入库后落库值以悬空 \ 结尾，二次拼接时转义掉 SQL 包裹引号](web-generic-sqli-mysql-column-truncation-backslash-pair-dangling.md) | verified | high | 2026-12-18 |
| [MySQL 双层 WAF 注入：双重 URL 编码 FUZZ 出被删空的 %XX token 拆关键字，改造 sqlmap percentage tamper 完成报错注入](web-generic-sqli-dual-waf-strip-token-double-urlencode-tamper.md) | verified | high | 2026-11-21 |
| [MySQL 堆叠注入关键字被过滤：SET @a 配合 PREPARE/EXECUTE 用 concat/hex/char 拼出 SELECT 执行](web-generic-sqli-mysql-stacked-prepare-execute-hex-char-keyword-bypass.md) | verified | high | 2026-11-16 |
| [MySQL 堆叠注入：分号结束原查询后追加 UPDATE/INSERT/DDL 任意语句（mysqli_multi_query 前提）](web-generic-sqli-stacked-query-statement-chaining.md) | verified | high | 2026-11-12 |
| [MySQL 字符集转换丢弃不完整 UTF-8 尾字节：admin%c2 在 utf8 连接 + latin1 表下等价于 admin，绕过 === 'admin' 严格比较](web-generic-sqli-mysql-latin1-charset-truncation-admin-bypass.md) | verified | high | 2026-12-14 |
| [MySQL 布尔盲注标准流程：length 二分定长 + substr 逐字符 + Intruder 集束炸弹批量爆破](web-generic-sqli-boolean-blind-length-substr-intruder.md) | verified | high | 2026-11-12 |
| [MySQL 布尔盲注：") 闭合后用 1/(case when 条件) 除零取 NULL 作 oracle，ascii 被 WAF 拦时改用 substr(...) like binary](web-generic-sqli-division-null-boolean-oracle-like-binary.md) | verified | medium | 2026-11-20 |
| [MySQL 引号内减号布尔盲注：admin'-(布尔表达式)-' 借字符串隐式转 0 得 0/-1 与 username 列数值比较（真→username error、假→password error），配 MID(...FROM -N)+REVERSE+FROM -1 免逗号倒序取哈希字符](web-generic-sqli-mysql-minus-arithmetic-boolean-blind-reverse-mid-from-negative.md) | verified | high | 2026-12-20 |
| [MySQL 报错注入函数补全：几何函数/GTID_SUBSET/JSON/DOUBLE 与 BIGINT 溢出/rand 主键重复的版本与回显长度差异](web-generic-sqli-mysql-alternative-error-functions-version-matrix.md) | verified | high | 2026-11-14 |
| [MySQL 报错注入用 GTID_SUBTRACT((子查询),'a') 触发 Malformed GTID set specification 回显数据；回显被截断时 REVERSE() 倒序读尾部](web-generic-sqli-mysql-gtid-subtract-error-extract-reverse-truncated.md) | verified | high | 2026-12-19 |
| [MySQL 报错注入被过滤时的语法级变形：and→or/xor/&&/||/%7c、!!! 代空格、-`函数名`、make_set/export_set 代 concat、procedure analyse 与 having min(0) 变体](web-generic-sqli-mysql-error-payload-syntax-mutation.md) | verified | high | 2026-11-17 |
| [MySQL 排序盲注：UNION SELECT 造猜测行与原记录行按 ORDER BY 比较列排序，页面只回显第一行 → 用回显翻转作布尔 oracle 逐字节恢复列值（select@a:= 绕过黑名单）](web-generic-sqli-union-row-order-by-sort-first-row-echo-blind.md) | verified | high | 2026-12-20 |
| [MySQL 文件读取另一条路：LOAD DATA [LOCAL] INFILE 把服务端/客户端文件导入临时表，BLOB + 随机终止符读二进制](web-generic-sqli-mysql-load-data-infile-file-read.md) | verified | high | 2026-11-14 |
| [MySQL 无列名注入：select 1,2 union select * 派生表后按数字列名 `2` 直接取未知列数据](web-generic-sqli-mysql-derived-table-ordinal-column-alias.md) | verified | high | 2026-12-15 |
| [MySQL 时间盲注标准流程：if(条件,sleep(N),1) 造延时 + Intruder 响应时间排序筛字符](web-generic-sqli-time-blind-if-sleep-intruder.md) | verified | high | 2026-11-12 |
| [MySQL 注入关键字五位置分隔符 FUZZ：用两字符组合逐位测试空白、注释与标点，按回显筛出 WAF 绕过串](web-generic-sqli-five-position-delimiter-fuzz-waf-bypass.md) | verified | high | 2026-11-20 |
| [MySQL 注入分块拼接任意文件：CONCAT 在表内累积 hex 片段后 INTO OUTFILE 精确导出](web-generic-sqli-mysql-chunked-concat-table-into-outfile.md) | verified | high | 2026-11-07 |
| [MySQL 注入点 INTO DUMPFILE 写二进制：CONVERT(0x..., CHAR) 会被截断（原文 84 字节），须用 CONVERT(..., BINARY)；JDBC executeQuery 单语句导致注入点无法 CREATE FUNCTION](web-generic-sqli-mysql-convert-binary-dumpfile-jdbc-single-statement-udf-boundary.md) | verified | medium | 2026-12-22 |
| [MySQL 注入点按语句子句定位矩阵：SELECT/INSERT/UPDATE/DELETE 各 clause 的边界探测与 error/time/bool/UNION/堆叠 PoC，PROCESSLIST 还原当前语句](web-generic-sqli-mysql-clause-position-injection-matrix.md) | verified | high | 2026-11-14 |
| [MySQL 注入读 PROCESSLIST.INFO 跨会话截获他人 SQL 中的明文凭据（SQLSnoop：哈希前的瞬态信息泄露）](web-generic-sqli-mysql-processlist-info-cross-session-plaintext-capture.md) | verified | high | 2026-12-25 |
| [MySQL 用户变量 @var:= 重排 select…from 与 union 顺序，绕过 WAF 对 union select from 组合的拦截](web-generic-sqli-mysql-user-variable-select-reorder-waf-bypass.md) | verified | medium | 2026-12-22 |
| [MySQL 用户变量在同一连接内两次求值不同（@t:=@t:=@t is not null）：SELECT 校验时算出本人 id、UPDATE 时算到 admin 记录的 id 注入绕过](web-generic-sqli-mysql-uservar-reeval-differential-select-update-id-hijack.md) | verified | medium | 2026-12-19 |
| [MySQL 盲注位运算逐位提取：ascii<<57..63>>63 每请求独立判定一位，请求可并行](web-generic-sqli-mysql-bit-shift-parallel-blind-extraction.md) | verified | high | 2026-11-17 |
| [MySQL 盲注用 CAST AS BINARY + RLIKE 正则判定字符类后分类猜解，并借 JWT 头部固定结构跳过前缀减少请求](web-generic-sqli-mysql-blind-rlike-binary-cast-class-extraction.md) | verified | medium | 2026-12-14 |
| [MySQL 约束攻击：超长用户名截断插入覆盖 admin 账户](web-generic-sqli-mysql-constraint-truncation-admin-overwrite.md) | verified | medium | 2026-11-05 |
| [MySQL 联合注入七步提取：order by 定列数、-1 union 占显示位、information_schema 拖库](web-generic-sqli-union-seven-step-extraction.md) | verified | high | 2026-11-12 |
| [MySQL 联合注入语法变形合集：group by 判列、版本注释/中文内敛/注释换行替代空格、辣鸡数据与 distinct/all/join/\N/{}/反引号变形、系统函数别名](web-generic-sqli-mysql-union-syntax-mutation-bypass.md) | verified | high | 2026-11-17 |
| [MySQL 非二进制字符串比较忽略尾随空格（PAD SPACE）的 SQL 约束攻击：注册 admin+多个空格 账号，登录时 username='admin   ' 与 admin 等价而越权](web-generic-sqli-mysql-trailing-space-pad-constraint-admin-login.md) | verified | medium | 2026-12-15 |
| [MySQL 非二进制比较忽略尾随空格 + 校验查询与取数查询字段不一致：注册「facebook␠␠」用自选 secret 通过 name+secret 校验，取详情只按 name 查命中官方行读出 flag](web-generic-sqli-mysql-trailing-space-pad-name-check-fetch-mismatch.md) | verified | medium | 2026-12-15 |
| [MySQL/MariaDB UNION 注入 + load_file 任意文件读取：列数探测后把文件内容回显到联合查询列](web-generic-sqli-mysql-union-load-file-read.md) | verified | high | 2026-11-06 |
| [NewBeeMall MyBatis ${} 两处注入：后台 goodsName 与前台 keyword 直拼 LIKE](web-generic-sqli-newbeemall-mybatis-dollar-goodsname-keyword.md) | verified | medium | 2026-11-05 |
| [NHibernate HQL 注入黑盒识别与 MSSQL 报错取数：Antlr 解析异常/查询泄漏定位 ORM，user→dbo 确认库型](web-generic-sqli-hql-nhibernate-antlr-error-mssql-cast-extraction.md) | verified | medium | 2026-11-21 |
| [Niushop B2C 商品筛选接口 attr_array 二维数组属性值拼接 where 字符串：getGoodsAttributeQuery→BaseModel::getQuery 前台 SQL 注入，sqlmap 直取库表](web-generic-sqli-niushop-getgoodsbylistconditions-attr-array-where-string.md) | verified | high | 2026-12-14 |
| [Niushop B2C 商城 goodsSearchList 的 order/sort 参数拼接进 ORDER BY：前台未授权排序注入，sqlmap 直取库表](web-generic-sqli-niushop-goodssearchlist-order-sort-concat.md) | verified | high | 2026-12-14 |
| [Niushop B2C 商城 promotionZone 的 group_id 拼接进 FIND_IN_SET 条件：ThinkPHP where() 字符串条件前台 SQL 注入，sqlmap 直取库表](web-generic-sqli-niushop-promotionzone-group-id-find-in-set-where-string.md) | verified | high | 2026-12-14 |
| [NocoBase myInAppChannels 的 filter.$lt 拼接进 Sequelize.literal 导致认证后 SQL 注入](web-generic-sqli-nocobase-myinappchannels-sequelize-literal.md) | verified | medium | 2026-11-05 |
| [NoSQL 文档整包落库的批量赋值：更新/新增接口未做字段白名单，注入 level/role/create_time 污染数据](web-generic-sqli-nosql-document-mass-assignment.md) | verified | high | 2026-11-10 |
| [OA JSP orderBy/sort 未走 sqlstr 导致 MySQL 报错注入（linkman_list_sel / listmember）](web-generic-sqli-oa-jsp-orderby-sort-updatexml.md) | verified | high | 2026-11-05 |
| [OA TranformdomoaServlet 按 #**# 拆分 multipart 字段名拼接 INSERT，时间盲注](web-generic-sqli-oa-jsf-tranformdomoa-multipart-field-sqli.md) | draft | high | 2026-11-05 |
| [oasys OA MyBatis $ 拼接注入：通知列表 sortMyNotice 的 baseKey 与通讯录 allDirector 的 alph/outtype 可报错/时间盲注，登录职工即可打](web-generic-sqli-oasys-mybatis-dollar-notice-address-injection.md) | verified | high | 2026-11-14 |
| [OFCMS 后台代码生成 create 直接执行请求 sql：Db.update 执行任意增删改语句，异常消息回显 updatexml 报错注入](web-generic-sqli-ofcms-system-generate-create-raw-sql.md) | verified | high | 2026-11-15 |
| [OKLite 1.2.25 前台上传文件名 INSERT 注入 + replace_f 文件替换写 PHP getshell](web-generic-sqli-oklite-upload-filename-insert-replace-move-webshell.md) | verified | high | 2026-12-14 |
| [OpenDocMan 1.2.7 ajax_udf.php add_value 未授权 UNION SQL 注入（CVE-2014-1945）：表名十六进制编码绕过单引号过滤，dump 用户表拿 SSH 凭据](web-generic-sqli-opendocman-ajax-udf-add-value-union-cve-2014-1945.md) | verified | high | 2026-11-12 |
| [OPENROWSET(BULK ... SINGLE_CLOB) + Ad Hoc Distributed Queries：用 T-SQL 读取服务器任意文本文件确认站点路径与配置](web-generic-sqli-mssql-openrowset-bulk-arbitrary-file-read.md) | verified | high | 2026-11-08 |
| [OpenSNS Ucenter Config 鉴权后 SQL 注入：uid 经 query_user → getNeedQueryData 直拼进 D('')->query() 原生 SQL](web-generic-sqli-opensns-ucenter-config-uid-needquery.md) | verified | high | 2026-12-15 |
| [OpenSNS 前台 SQL 注入：Ucenter getExpandInfo → _profile_group_list → getRoleFieldIds 把 $uid 直拼进 ThinkPHP 字符串 where('uid=' . $uid)](web-generic-sqli-opensns-ucenter-getexpandinfo-uid.md) | verified | high | 2026-12-15 |
| [Oracle 10g DBMS_EXPORT_EXTENSION.GET_DOMAIN_INDEX_TABLES PL/SQL 注入执行任意 DDL：建 Java Source + grant_permission + 函数实现命令执行与 /dev/tcp 反弹 shell](web-generic-sqli-oracle-dbms-export-extension-java-cmd-reverse-shell.md) | verified | high | 2026-12-16 |
| [Oracle CREATE LIBRARY 外部库加载恶意 .so：以数据库进程权限执行系统命令](web-generic-sqli-oracle-create-library-external-so-command-exec.md) | verified | high | 2026-11-11 |
| [Oracle INSERT 语句注入的手工构造：以 ORA-00917/ORA-01756/ORA-00936 报错为向导，,-- 注释掉余下值，,USER)-- 闭合 VALUES 用内置函数 USER/SYSDATE 回显](web-generic-sqli-oracle-insert-statement-error-guided-builtin-user-sysdate.md) | verified | high | 2026-12-20 |
| [Oracle SQL 注入无回显外带：XMLType 外部 DTD 实体触发数据库 HTTP 请求，子查询结果拼进 URL（CVE-2014-6577）](web-generic-sqli-oracle-xxe-xmltype-oob-exfil.md) | verified | high | 2026-12-14 |
| [Oracle 布尔盲注：and/or 闭合失败时用 || 拼接把注入表达式拼回已知账号，ASCII(SUBSTR)+偏移使 CHR 恒为缺失字符](web-generic-sqli-oracle-concat-reconstruct-account-ascii-chr-blind.md) | verified | high | 2026-11-20 |
| [Oracle 应用用 dbms_assert.enquote_literal 防注入时的旧版绕过：常规 ' or 1=1 报 ORA-06502，改在字段传单个 ' 得 ORA-00917 即可判定并脱离引号上下文](web-generic-sqli-oracle-dbms-assert-enquote-literal-single-quote-bypass.md) | verified | medium | 2026-12-20 |
| [Oracle 报错注入函数集：ctxsys.drithsx.sn、XMLType、dbms_xdb_version、sqlid_to_sqlhash、ord_dicom、utl_inaddr 把子查询结果带进错误信息](web-generic-sqli-oracle-error-functions-compendium.md) | verified | high | 2026-11-17 |
| [Oracle 数字字面量后缀粘连关键字：-1.Dunion/-1.Funion 把 union 并入数字 token，绕过按空白或词边界匹配的 WAF](web-generic-sqli-oracle-numeric-literal-suffix-union-waf-bypass.md) | verified | medium | 2026-11-16 |
| [Oracle 无回显外带：utl_http.request 与 HTTPURITYPE GETCLOB 拼数据到 URL，utl_inaddr 走 DNSLog](web-generic-sqli-oracle-utl-http-httpuritype-oob.md) | verified | high | 2026-11-17 |
| [Oracle 注入借 dbms_xmlquery.newcontext 编译 Java Source：创建 LINXRUNCMD 函数后以数据库权限执行系统命令](web-generic-sqli-oracle-dbms-xmlquery-java-source-command-exec.md) | verified | medium | 2026-11-08 |
| [Oracle 注入后 UTL_FILE 写文件：CREATE DIRECTORY 指向 Web 目录，utl_file.fopen/put_line 写 JSP 拿 WebShell 或按行导出查询数据](web-generic-sqli-oracle-utl-file-write-webroot-webshell.md) | verified | medium | 2026-12-22 |
| [Oracle 注入绕过安全狗：空白符替代 fuzz、大小写与 CHR 拼接、注入通道切换、union 分块传输与脏数据兜底](web-generic-sqli-oracle-safedog-whitespace-chr-chunked-bypass.md) | verified | high | 2026-11-16 |
| [Oracle 注入黑名单环境绕过：Java Source 解压落地恶意 .so，再 CREATE LIBRARY 外部函数执行命令](web-generic-sqli-oracle-waf-java-source-write-so-library-rce.md) | verified | medium | 2026-11-11 |
| [Oracle 注释上下文错位绕过安全狗：REGEXP_LIKE 字符串参数藏 /*、结尾 --*/ 收口，WAF 把 union 段当注释跳过而 Oracle 正常执行](web-generic-sqli-oracle-comment-context-mismatch-safedog-bypass.md) | verified | high | 2026-11-16 |
| [Oracle 用 1/0 除零报错当布尔 oracle：CASE WHEN 条件 THEN 1 ELSE 1/0，并注册为 sqlmap 自定义 boolean_blind payload 提速](web-generic-sqli-oracle-case-divzero-error-boolean-oracle.md) | verified | high | 2026-11-11 |
| [Oracle 登录框 WAF 受限手注：报错差分排除 DBMS + ascii 与 1/(ascii(x)-guess) 除零报错盲注（mitmproxy 刷新一次性 sessionID）](web-generic-sqli-oracle-login-error-diff-divzero-ascii-blind.md) | verified | high | 2026-12-10 |
| [Oracle 盲注：decode 条件化布尔判定与 dbms_pipe.receive_message 延时，instr/ascii 逐字符提取](web-generic-sqli-oracle-decode-boolean-time-blind.md) | verified | high | 2026-11-17 |
| [Oracle 联合查询注入：order by 定列数、按列类型配 union select 与 dual，经 user_tables/user_tab_columns 枚举并取数](web-generic-sqli-oracle-union-type-sensitive-dual-enumeration.md) | verified | high | 2026-11-17 |
| [Oracle 高权限 SQL 会话下 Java Source 命令执行：DBMS_JVM_EXP_PERMS 授予 FilePermission/RuntimePermission](web-generic-sqli-oracle-java-source-dbms-jvm-exp-perms-command-exec.md) | verified | medium | 2026-11-11 |
| [ORDER BY 反引号包裹列名 + mysqli escape_string：mysql_real_escape_string 不转义反引号，order=winner` limit 1# 闭合注入](web-generic-sqli-order-by-backtick-identifier-close-mysql-escape-string.md) | verified | high | 2026-12-15 |
| [ORDER BY 大小比较盲注：UNION 注入候选串作排序键，按首行回显逐字符还原密码](web-generic-sqli-order-by-union-lexicographic-blind.md) | verified | high | 2026-11-07 |
| [ORDER BY 子句 RAND(表达式) 种子布尔侧信道：order by winner is not null, RAND(<bool>)# 用行序差异当 oracle（sleep/benchmark 不可用时）](web-generic-sqli-orderby-rand-seed-boolean-side-channel.md) | verified | high | 2026-12-15 |
| [ORDER BY 注入 INTO OUTFILE 写 webshell：上传文件名承载 PHP 代码 + 正则未锚点绕过](web-generic-sqli-order-by-into-outfile-filename-webshell.md) | verified | high | 2026-11-06 |
| [ORDER BY 表达式位运算布尔盲注：order by id|1 / id|2 让行序随表达式变化，order by |(select(...)regexp '...')+1 逐字符猜解](web-generic-sqli-orderby-bitwise-or-expression-blind.md) | verified | medium | 2026-12-15 |
| [ORDER BY/标识符位置 SQL 注入：esc_sql 只转义引号、esc_attr 只转义 HTML，对无需引号的排序子句无效（WordPress 插件通用模式）](web-generic-sqli-order-by-escsql-identifier-context-mismatch.md) | verified | high | 2026-12-14 |
| [orderType 排序注入：逗号 + if(sleep) 被 WAF 403，重复参数 HPP 绕过做时间盲注](web-generic-sqli-orderby-ordertype-hpp-parameter-pollution-blind.md) | verified | high | 2026-11-07 |
| [OurPHPCMS 后台商品添加 SQL 时间盲注：optitleid[]/op[] 数组绕过 explode 拆分，从 insert 的 OP_Specificationsid 单引号逃逸打出 sleep](web-generic-sqli-ourphpcms-product-add-optitleid-time-blind.md) | verified | high | 2026-11-14 |
| [PageVo.sort 拼接 order by 进入 MyBatis ${pageSql}：分页实体污染多个列表接口的 ORDER BY 注入](web-generic-sqli-pagevo-sort-orderby-pagesql-injection.md) | verified | high | 2026-11-07 |
| [PbootCMS 前台 GET 参数名注入：ext_ 前缀键、搜索与 api search 把 $_GET 键名未过滤拼进 WHERE，值被转义键不转义，updatexml 报错回显管理员哈希](web-generic-sqli-pbootcms-get-key-where-ext-search-injection.md) | verified | high | 2026-12-19 |
| [PbootCMS 前台 tag 参数注入 {pboot:list filter=} 标签：未转义左值闭合括号 UNION SELECT 读后台密码哈希，char() 变体打 XSS](web-generic-sqli-pbootcms-tag-list-filter-union-admin-hash.md) | verified | high | 2026-12-10 |
| [PbootCMS 留言/自定义表单 INSERT 键名注入：二维数组 POST 的数组键进 INSERT 列名列表，updatexml 报错回显 user() 与管理员哈希](web-generic-sqli-pbootcms-insert-array-key-column-injection.md) | verified | high | 2026-12-19 |
| [PDO 原生预处理 prepare 阶段报错注入边界：updatexml(user()) 可回显、子查询取不到表数据](web-generic-sqli-pdo-native-prepare-error-injection-boundary.md) | verified | medium | 2026-11-16 |
| [PDO 模拟预编译占位符错位注入：反引号列名拼接配合反斜杠逃逸](web-generic-sqli-pdo-emulated-prepare-identifier.md) | verified | medium | 2026-11-06 |
| [PDO 默认开启多语句导致堆叠注入：PHP < 5.5.21 或未设 PDO::MYSQL_ATTR_MULTI_STATEMENTS=false 时拼接 SQL 可追加任意语句](web-generic-sqli-pdo-default-multi-statements-stacked.md) | verified | high | 2026-12-18 |
| [PHP arr2sql 只转义值不转义键：ajaxset 的 type 参数被当作 UPDATE 列名，键名注入 database() 改写字段](web-generic-sqli-php-arr2sql-array-key-update-injection.md) | verified | high | 2026-11-20 |
| [PHP CMS 后台 insert 封装值不转义：任意 POST 字段闭合 INSERT 值列表时间盲注](web-generic-sqli-php-insert-helper-value-timeblind.md) | verified | high | 2026-12-13 |
| [PHP md5($str,true) 原始二进制摘要拼进 SQL：ffifdyop 的摘要含 'or' 造成登录绕过](web-generic-sqli-php-md5-raw-true-binary-ffifdyop.md) | verified | high | 2026-11-14 |
| [PHP md5($str,true) 原始摘要尾字节为反斜杠（md5(128) 以 0x5c 结尾）吃掉 SQL 闭合引号：跨字段重开字符串绕过另一参数 addslashes，OR 1=1# 登录绕过](web-generic-sqli-php-md5-raw-true-trailing-backslash-quote-escape.md) | verified | high | 2026-12-19 |
| [PHP switch 弱比较与 MySQL 隐式转整型共用数字前缀：type 参数传 +25,25) or sleep(1)# 同时通过两处校验，数字后的尾巴在引号被闭合处当 SQL 执行](web-generic-sqli-php-switch-mysql-numeric-prefix-type-bypass.md) | verified | high | 2026-12-18 |
| [PHP Undefined index 报错泄露隐藏参数名：补上 ver=1 触发页面差异，继续探测符号确认 SQL 注入并 sqlmap 拖库](web-generic-sqli-php-undefined-index-ver-param-discovery.md) | verified | medium | 2026-12-14 |
| [PHP 全局变量注册遍历 $_POST/$_GET（$$k = maddslashes($v)）覆盖表前缀 $tblprefix 与报错开关 $phpviewerror：vote.php 的 FROM {$tblprefix}votes 表名位置报错注入（updatexml 回显）](web-generic-sqli-global-variable-registration-tblprefix-phpviewerror-error-injection.md) | verified | medium | 2026-12-21 |
| [PHP 关键词黑名单先于 stripslashes：把 union/select 拆成 uni\on、sel\ect 的 UNION 注入](web-generic-sqli-keyword-blacklist-stripslashes-split-backslash-bypass.md) | verified | high | 2026-11-15 |
| [PHP 多参数拼接 SQL 注入：逐参数正则过滤被跨参数拆分绕过 + 反斜杠逃逸单引号，时间盲注读 flag（php2）](web-generic-sqli-php-multi-param-concat-backslash-cross-boundary.md) | verified | high | 2026-11-08 |
| [PHP 搜索接口 LIKE "%$word%" 双引号拼接注入：UNION 拖库、INTO OUTFILE 写 Webshell/反弹 Shell](web-generic-sqli-php-like-double-quote-union-outfile.md) | verified | high | 2026-11-05 |
| [PHP 数组参数注入 MongoDB 操作符：username[$ne]=1 登录绕过与 $gt 盲注枚举](web-generic-sqli-php-array-parameter-mongodb-operator-injection.md) | verified | high | 2026-11-10 |
| [PHP 数组参数过滤器回调写错导致 addslashes 失效：serialize 后拼接 SQL 注入](web-generic-sqli-php-array-filter-walk-recursive-unfiltered.md) | verified | high | 2026-11-05 |
| [PHP 框架 sql_get 命名占位符实为字符串替换：账号查重处 :name 拼接导致时间盲注](web-generic-sqli-php-named-placeholder-raw-substitution-time-blind.md) | verified | high | 2026-11-17 |
| [PHP 用户密码被插值进 sprintf 格式串：pass=%1$'=0# 借 %1$ 吞掉 addslashes 反斜杠后 SQL 变 password=''=0#' 恒真，绕过 addslashes 登录 admin](web-generic-sqli-php-sprintf-positional-format-addslashes-bypass.md) | verified | medium | 2026-12-15 |
| [PHP 转义后再 urldecode 的顺序错位注入：请求 %2527，mysql_real_escape_string/addslashes 不处理百分号，二次解码还原单引号](web-generic-sqli-escape-before-urldecode-second-order-encoding.md) | verified | high | 2026-11-16 |
| [PHP 转义后经 iconv('utf-8','gbk') 转换再执行 SQL：GBK 编码尾字节 0x5C 吃掉转义反斜杠造成宽字节注入，base64+unserialize 参数绕过全局过滤](web-generic-sqli-iconv-utf8-to-gbk-wide-byte-unserialize-bypass.md) | verified | medium | 2026-12-15 |
| [PHP 递归 escape 只过滤数组值不过滤键：POST 数组语法把引号塞进 HTTP_USER_AGENT 键，serialize 键名原样进 SQL 做数据库 session 的 UPDATE 单行注入改写 data](web-generic-sqli-php-escape-array-key-serialize-session-update-injection.md) | verified | medium | 2026-12-19 |
| [PHP 非严格 in_array 白名单（range(1,COUNT(*))）+ 数值位 SQL 注入：or/concat/sub/hex 被黑名单过滤时用 updatexml(1,make_set(3,'~',(select flag from flag)),1) 报错读出](web-generic-sqli-in-array-loose-whitelist-updatexml-make-set.md) | verified | medium | 2026-12-21 |
| [PHPCMS v9 后台专题统计 SQL 注入：poster stat 的 group 参数被反引号包裹后直拼 GROUP BY，闭合反引号后 ORDER BY 子查询 updatexml 报错](web-generic-sqli-phpcms-poster-stat-group-orderby-updatexml.md) | verified | medium | 2026-12-22 |
| [PHPCMS v9 后台模型字段添加 SQL 注入：db->insert($_POST['info']) 整数组入库，键可控闭合列清单 → updatexml 报错注入](web-generic-sqli-phpcms-sitemodel-field-add-info-array-key-insert.md) | verified | medium | 2026-12-22 |
| [PHPCMS v9 后台短消息搜索 SQL 注入：extract($_POST['search']) 覆盖 $where，to_sqls 数组键未转义 → UNION INTO OUTFILE 写 webshell](web-generic-sqli-phpcms-message-search-extract-where-array-key-outfile.md) | verified | medium | 2026-12-22 |
| [PHPCMS v9.6.0 前台 SQL 注入：down.php 解密 a_k → parse_str 变量覆盖 $id → get_one/sqls 未过滤拼接（swfupload_json 加密 oracle + userid_flash 登录绕过）](web-generic-sqli-phpcms960-down-ak-parse-str.md) | verified | medium | 2026-12-15 |
| [PHPCMS v9.6.2 前台 SQL 注入：伪造 <cookie_pre>auth Cookie（auth_key+ip 派生的 get_auth_key('login') 双层 sys_auth）解出未过滤 userid 进 get_one](web-generic-sqli-phpcms962-member-auth-cookie-sqli.md) | verified | medium | 2026-12-15 |
| [PHPGurukul Small CRM 1.0 后台 edit-user.php 的 id 单引号字符串注入：POST 分支拼接 SQL，UNION 十列取 database()](web-generic-sqli-phpgurukul-crm-edit-user-get-post-id-union.md) | verified | high | 2026-11-08 |
| [PHPGurukul Student Record Management System 3.2 login.php 登录处 UNION 注入（CVE-2025-5216）](web-generic-sqli-phpgurukul-student-record-login-union.md) | verified | high | 2026-11-05 |
| [PHPGurukul 在线课程注册系统 my-profile.php cgpa 参数时间盲注（CVE-2025-10663）](web-generic-sqli-phpgurukul-myprofile-cgpa-time-blind.md) | verified | high | 2026-11-05 |
| [phpMyAdmin PMASA-2020-1（5.0.0）：server_privileges validate_username 参数拼接 mysql.user 查询，登录用户可报错注入](web-generic-sqli-phpmyadmin-pmasa-2020-1-validate-username.md) | verified | high | 2026-12-14 |
| [phpMyAdmin SearchController getDataRowAction 拼接 SQL：CVE-2020-26935 后台 where_clause 报错注入](web-generic-sqli-phpmyadmin-cve-2020-26935-getdatarow-where-clause.md) | verified | high | 2026-11-20 |
| [phpStudy Linux 面板 8090 本地服务登录 SQL 注入：username 堆叠 INSERT INTO TASKMNG 建计划任务写 PHP Webshell](web-generic-sqli-phpstudy-linux-panel-socket-login-taskmng-webshell.md) | verified | medium | 2026-11-08 |
| [Piwigo 2.7.1 评分 rate 参数先过 in_array 松散校验再直接拼进 INSERT：数字前缀 payload 同时骗过白名单与注入](web-generic-sqli-piwigo-rate-in-array-loose-rating-injection.md) | verified | high | 2026-12-13 |
| [POSCMS 会员附件管理 module 参数拼进 LIKE 双引号串：module=photo" or updatexml(1,concat(1,0x7e,user()),1);# 报错注入](web-generic-sqli-poscms-member-attachment-module-like-updatexml-error.md) | verified | medium | 2026-12-16 |
| [PostgreSQL ORDER BY CASE WHEN 排序翻转盲注：以结果行序为布尔 oracle 逐字节拖库](web-generic-sqli-postgresql-order-by-case-order-flip-blind.md) | verified | high | 2026-12-13 |
| [PostgreSQL ORDER BY/表达式注入用 pg_ls_dir 目录存在性做布尔盲注 oracle：ascii(substring(password,pos,1))-猜测 作 substring 长度拼 /proc 路径，命中时路径存在、否则报错 404](web-generic-sqli-postgres-pg-ls-dir-existence-boolean-oracle-order-by.md) | verified | high | 2026-12-19 |
| [PostgreSQL SQL 注入语法与 WAF 绕过：/**/ 分隔、; -- - 截断、美元引用/CHR 拼接绕引号与堆叠查询](web-generic-sqli-postgresql-syntax-waf-bypass.md) | verified | medium | 2026-11-18 |
| [PostgreSQL SQL 注入：pg_read_file/pg_ls_dir 读文件与 COPY TO PROGRAM 命令执行](web-generic-sqli-postgres-copy-to-program-rce.md) | verified | high | 2026-11-05 |
| [PostgreSQL 受限报错注入：::int 类型转换回显 + 换行代替空格压缩长度 + array_to_string(array_agg()) 聚合多行](web-generic-sqli-postgres-int-cast-error-array-agg-multirow.md) | verified | high | 2026-11-18 |
| [PostgreSQL 堆叠注入 COPY ... TO 写文件 WebShell：以数据库进程用户把查询结果落盘到 Web 目录](web-generic-sqli-postgres-copy-to-file-webshell.md) | verified | medium | 2026-12-14 |
| [PostgreSQL 按注入子句定制布尔/时间盲注：SELECT/WHERE/FROM/ORDER BY/OFFSET/HAVING 的 CASE WHEN+COUNT+SIMILAR TO+pg_sleep 构造](web-generic-sqli-postgresql-clause-blind-extraction.md) | verified | medium | 2026-11-18 |
| [PostgreSQL 极端黑名单注入：U& 双引号标识符取列、$$拼接/LPAD 造串、LPAD+LENGTH 布尔 oracle 与 split_part/VARCHAR 逐字符外带](web-generic-sqli-postgresql-blacklist-identifier-dollar-lpad-splitpart.md) | verified | high | 2026-11-21 |
| [PostgreSQL 注入仅允许 SELECT：用 lo_import/lo_get/lo_export 读写数据库服务器文件](web-generic-sqli-postgresql-lo-import-file-read-write.md) | verified | high | 2026-11-05 |
| [PostgreSQL 注入无 information_schema 取列名：json_object_keys + json_populate_record](web-generic-sqli-postgres-json-column-enum.md) | verified | high | 2026-11-07 |
| [PostgreSQL 注入绕 WAF：关键字间插入 /*"*/ 注释与 JSON Unicode 转义](web-generic-sqli-postgres-waf-comment-quote-bypass.md) | verified | high | 2026-11-07 |
| [PostgreSQL 注入被拦截 SELECT 关键字：用 query_to_xml 以字符串参数执行动态 SQL 拖库与读文件](web-generic-sqli-postgresql-query-to-xml-dynamic-sql-select-bypass.md) | verified | high | 2026-12-13 |
| [PostgreSQL 注入读取 pg_shadow 口令哈希：SCRAM-SHA-256 用 hashcat -m 28600 离线爆破](web-generic-sqli-postgresql-pg-shadow-scram-hashcat-crack.md) | verified | high | 2026-12-13 |
| [PostgreSQL 登录点布尔类型报错泄露原句：invalid input syntax for type boolean 回显 LINE 1 括号结构，用 admin') or 'a' like 'a') -- 闭合绕过](web-generic-sqli-postgresql-boolean-type-error-line-leak-parenthesis-closure.md) | verified | medium | 2026-12-21 |
| [PostgreSQL 盲注 OOB 外带：dblink_connect 把查询结果拼进连接串 user= 参数，攻击者自建 psql 5432 端口 tcpdump 读到明文；pg_read_file 不可用时用 lo_import+lo_get 读文件](web-generic-sqli-postgres-dblink-connect-oob-user-param-exfil.md) | verified | medium | 2026-12-15 |
| [PostgreSQL 超管盲注 DNS 带外：dblink_connect 验证出网后，用 COPY ... FROM 的 Windows UNC 路径把 hex 数据拼进主机名，触发 DNS 解析带出](web-generic-sqli-postgres-copy-from-unc-dns-oob-exfil.md) | verified | medium | 2026-12-20 |
| [psycopg3 ClientCursor 把双引号标识符内的 %s 也当占位符、参数中的双引号不转义：客户端 %s 文本替换可在标识符位置注入 PostgreSQL SQL](web-generic-sqli-psycopg-clientcursor-quoted-identifier-placeholder.md) | verified | high | 2026-12-25 |
| [Redis 结果缓存掩盖 SQL 注入：随机 PHPSESSID + 不存在手机号强制 cache miss，phone 拼接注入后结果再写入缓存](web-generic-sqli-redis-cache-miss-random-phone-bypass.md) | verified | high | 2026-11-11 |
| [REGEXP/LIKE 前缀匹配盲注 + 反斜杠逃逸单引号 + hex 正则注出登录口令](web-generic-sqli-regexp-like-prefix-blind-backslash-escape-hex-login.md) | verified | high | 2026-11-22 |
| [RootHub MyBatis LIKE 拼接注入：搜索 s 与后台 nodeTitle 两处 ${}](web-generic-sqli-roothub-mybatis-like-dollar-brace.md) | verified | medium | 2026-11-05 |
| [RuoYi <4.7.5 后台 /tool/gen/createTable 建表参数直入 MyBatis ${sql}：CREATE TABLE ... AS SELECT 叠 extractvalue 报错注入](web-generic-sqli-ruoyi-gen-createtable-sql-execution.md) | verified | high | 2026-11-11 |
| [RuoYi 数据权限 ${params.dataScope} SQL 注入：admin 跳过切面覆盖后直入 Mapper](web-generic-sqli-ruoyi-datascope-params-admin-bypass.md) | verified | high | 2026-11-07 |
| [RuoYi 部门编辑 ancestors 写入后拼进 IN (${ancestors})：同请求内二阶 SQL 注入](web-generic-sqli-ruoyi-dept-ancestors-second-order-in.md) | verified | high | 2026-11-07 |
| [SeaCMS 12.9 后台 admin_datarelate.php 任意 SQL 执行：ExecuteNoneQuery2 缺 CheckSql 绕过 SQL 安全检查](web-generic-sqli-seacms-admin-datarelate-execute-none-query.md) | verified | high | 2026-11-08 |
| [SeaCMS 12.9 未授权 SQL 注入：dmku/index.php ac=edit 弹幕编辑直接拼接 cid/text/color](web-generic-sqli-seacms-dmku-unauth-danmaku-edit.md) | verified | high | 2026-11-08 |
| [SeaCMS V9.9 后台两处 addslashes 失效的无引号拼接 SQL 注入：movevideo 的 leftSelect 与 admin_tempvideo import 的 e_id 报错注入](web-generic-sqli-seacms-v99-admin-unquoted-concat-leftselect-eid.md) | verified | medium | 2026-12-15 |
| [SeaCMS ≤13.3 admin_members.php 后台多处 SQL 注入：uid/uname/id 直接拼接（CVE-2025-10662）](web-generic-sqli-seacms-admin-members-multi-param.md) | verified | high | 2026-11-05 |
| [search POST 参数 SQL 注入（UNION + 时间盲注）拖库获取明文口令并破解 MD5 admin 口令](web-generic-sqli-search-union-time-blind-credential-dump.md) | verified | high | 2026-11-08 |
| [SELECT 参数点全部参数化不代表安全：转测 UPDATE/INSERT 参数点，资料修改处 UPDATE 拼接致 MSSQL WAITFOR 时间盲注](web-generic-sqli-select-parameterized-update-insert-unparameterized-time-blind.md) | verified | high | 2026-12-14 |
| [select 被过滤时的文件读取盲注：不写 select，直接用 load_file() 进 if()/hex()/like 条件表达式做布尔判断](web-generic-sqli-mysql-load-file-no-select-if-blind.md) | verified | medium | 2026-12-18 |
| [SELECT 被黑名单禁用时用 DELETE ... WHERE col LIKE '前缀%' AND SLEEP(5) 做非破坏时间盲注：单语句入口下 show 侦查 + 逐字符猜解](web-generic-sqli-delete-like-sleep-non-destructive-time-blind.md) | verified | medium | 2026-12-13 |
| [Service 层直接拼接 SQL 的注入：表名 defkey、条件 username 与整段 SQL 片段 sqlXT 全部字符串拼接，sqlmap 时间盲注确认](web-generic-sqli-service-layer-table-sqlxt-concat-injection.md) | verified | high | 2026-11-18 |
| [SET 与空白被过滤的堆叠注入：在 WHERE 表达式中用 @var:=char(整句) 赋值、PREPARE/EXECUTE 写 webshell](web-generic-sqli-where-assign-var-prepare-stacked-outfile.md) | verified | medium | 2026-12-13 |
| [Showdoc < 3.2.6 item/pwd 的 item_id 拼接注入：接口自取验证码 + OCR 识别，UNION 布尔盲注外带 user_token](web-generic-sqli-showdoc-item-pwd-item-id-union-captcha-ocr-user-token.md) | verified | high | 2026-11-08 |
| [SiteServer ajaxCmsService GetTitles 的 title 参数 UNION 注入：拖 bairong_Administrator 的账号/口令/盐](web-generic-sqli-siteserver-ajaxcmsservice-gettitles-union-admin.md) | verified | high | 2026-11-17 |
| [SiteServer CMS 6.8.3 后台多处 SQL 盲注：pageLogError.aspx POST 字段、pageAdministrator.aspx lastActivityDate、pageUser.aspx searchType](web-generic-sqli-siteserver-admin-multi-point-blind.md) | verified | medium | 2026-12-17 |
| [SiteServer CMS V6.15.51 libraryText/list keyword SQL 注入：API Key 访问 + 堆叠查询写 UDF](web-generic-sqli-siteserver-cve-2021-42655-librarytext-udf.md) | verified | high | 2026-11-05 |
| [SiteServer CMS 检索分页接口 /api/stl/actions/search：ajaxDivId 拼进 onclick 后再被模板二次解析成 {stl:sqlContent} 实体，queryString 直达 ExecuteScalar<string> 的前台 SQL 注入](web-generic-sqli-siteserver-stl-search-ajaxdivid-second-parse-sql-injection.md) | verified | high | 2026-12-25 |
| [SlickQuiz get_quiz_by_id 把 GET id 直接拼进 SQL：后台 UNION 注入拖 wp_users 邮箱/登录名/密码哈希](web-generic-sqli-wordpress-slickquiz-get-quiz-by-id.md) | verified | high | 2026-12-14 |
| [sobey-mchEditor wxarticleList 未授权 SQL 注入：String.format 拼接叠加 getRequestURI 白名单路径穿越绕过](web-generic-sqli-sobey-mcheditor-wxarticlelist-whitelist-bypass.md) | verified | medium | 2026-11-07 |
| [SourceCodester Stock Management System 1.0 后台三处 view 页面 id 参数 UNION 注入（CVE-2025-4786/4787/4267）](web-generic-sqli-sourcecodester-stock-view-id-union.md) | verified | high | 2026-11-05 |
| [SourceCodester Stock Management System 1.0 登录 username 参数时间盲注（CVE-2025-4283）](web-generic-sqli-sourcecodester-stock-login-time-blind.md) | verified | high | 2026-11-05 |
| [sp_oacreate Scripting.FileSystemObject 以数据库服务账户落盘 ASP 木马：不走 HTTP 上传、文件属主为高权限进程，360 等杀软不查杀且低权木马会话改不动该文件](web-generic-sqli-mssql-ole-fso-write-webshell-av-survive.md) | verified | high | 2026-11-08 |
| [Spring Boot RBAC 后台 UserMapper ${} LIKE 注入：getFuzzyUserByPage 的 nickName/userName 拼接，单引号报错、BoundSql 确认拼接与 sqlmap 时间盲注拖库（user:list 权限）](web-generic-sqli-spring-rbac-mybatis-dollar-username-nickname-like.md) | verified | high | 2026-12-25 |
| [Spring Boot RBAC 系统 MyBatis ${} 两处注入：字典 dictName LIKE 与部门 params.dataScope 数据范围](web-generic-sqli-spring-rbac-mybatis-dollar-dictname-datascope.md) | verified | high | 2026-11-07 |
| [Spring Boot 字典接口 /option/{table}/{column} 免鉴权，MyBatis `SELECT ${column} FROM ${table}` 路径变量标识符注入](web-generic-sqli-mybatis-option-table-column-pathvar-unauth.md) | verified | high | 2026-12-10 |
| [Spring OAuth 客户端信息接口 client_id 堆叠 SQL 注入：union 读 oauth_access_token.token 序列化凭证并可堆叠改写](web-generic-sqli-spring-oauth-show-client-client-id-stacked-token.md) | verified | medium | 2026-11-16 |
| [Spring 平台组件查询接口 /api/getComponentByIdByName.shtml name 参数单引号报错注入并泄漏绝对路径](web-generic-sqli-spring-component-name-error-injection.md) | verified | high | 2026-11-16 |
| [SQL HEX 编码混淆：declare @a varchar(8000); set @a=0x<hex>; exec(@a) 动态执行十六进制 T-SQL，绕过 WAF/DAM/数据库防火墙的关键字检测](web-generic-sqli-mssql-hex-encoded-tsql-exec-a-obfuscation.md) | verified | high | 2026-12-21 |
| [SQL Quine 绕过 UNION 结果自校验：REPLACE(@a:=模板, 占位符, HEX(@a)) 让返回行等于注入 payload 自身（含 SHA2 变体）](web-generic-sqli-replace-hex-self-referential-quine.md) | verified | high | 2026-11-06 |
| [SQL Server 堆叠注入开启 xp_cmdshell 与 OLE 自动化实现命令执行](web-generic-sqli-mssql-stacked-xp-cmdshell.md) | verified | high | 2026-11-04 |
| [SQL 报错注入：用 updatexml、extractvalue 与类型转换错误回显数据](web-generic-sqli-error-based-extraction.md) | verified | high | 2026-11-05 |
| [SQL 注入 INTO OUTFILE 写 Web 根失败时：先用站点照片上传确认唯一可写目录，再把 PHP 马写入 upload 目录](web-generic-sqli-mysql-outfile-upload-dir-writable-discovery-webshell.md) | verified | high | 2026-11-16 |
| [SQL 注入 INTO OUTFILE/--file-write 遇目标 web 目录不可写：反查同 IP 历史域名找可写旁站 webroot 写 WebShell](web-generic-sqli-outfile-unwritable-reverse-ip-sibling-vhost-webshell.md) | verified | medium | 2026-11-17 |
| [SQL 注入 OR 被过滤时的 LIKE 万能密码：SQLite 下 admin' like '%' -- 借比较运算符同优先级左结合恒真绕过登录](web-generic-sqli-like-operator-universal-password-sqlite.md) | verified | high | 2026-12-20 |
| [SQL 注入 WAF 绕过：关键字中插 %0a 拆分正则 + 十六进制字面量替代单引号](web-generic-sqli-waf-newline-keyword-split-hex.md) | verified | high | 2026-11-05 |
| [SQL 注入启发式探测：随机引号串报错/类型转换报错/算术求值差异一次请求初筛可注入参数（sqlmap heuristic check）](web-generic-sqli-sqlmap-heuristic-probe.md) | verified | medium | 2026-11-10 |
| [SQL 注入数据库指纹清单：用 Oracle/MySQL/MSSQL 特有函数、系统表、注释与语法差异判断后端 DBMS](web-generic-sqli-db-fingerprint-oracle-mysql-mssql.md) | verified | high | 2026-11-21 |
| [SQL 注入数据库指纹：PostgreSQL/达梦/GaussDB 的版本函数与系统视图差异](web-generic-sqli-db-fingerprint-postgres-dameng-gaussdb.md) | verified | high | 2026-11-07 |
| [SQL 注入无回显的 DNS 带外取数：LOAD_FILE UNC 与 xp_cmdshell ping](web-generic-sqli-dnslog-oob-exfiltration.md) | verified | medium | 2026-11-05 |
| [SQL 注入空格被过滤且 /**/ 被替换为空：用 /*/**/*/ 嵌套注释充当空格、反引号包裹含特殊字符表名](web-generic-sqli-nested-comment-space-bypass-backtick-table.md) | verified | high | 2026-12-13 |
| [SQL 注入黑名单按字面量过滤 information_schema.TABLES/COLUMNS：点号两侧加空格写成 information_schema . TABLES / . COLUMNS 绕过，union 被滤改布尔盲注拖出管理员口令](web-generic-sqli-information-schema-dot-space-filter-bypass.md) | verified | medium | 2026-12-20 |
| [SQL 注入黑名单绕过：user=\ 的反斜杠转义闭合引号把后半句变字符串再接 || 布尔，;%00 替代被禁的 #/-- 注释，regexp 盲注代替被禁的 substr/mid/like/or 逐位爆破密码](web-generic-sqli-backslash-escape-semicolon-null-regexp-blind-blacklist-bypass.md) | verified | high | 2026-12-20 |
| [SQL 注入：关键字被单次替换为空时用双写还原 select/or/and](web-generic-sqli-keyword-double-write-bypass.md) | verified | high | 2026-11-05 |
| [SQL 盲注逐字符猜解效率优化：二分法与按位与约 7 次请求/字符，替代遍历法约 46 次](web-generic-sqli-blind-char-extraction-binary-bitwise-efficiency.md) | verified | high | 2026-12-13 |
| [SQL 问号占位符顺序替换注入——用户数据里的 ? 抢占后续占位符，使后一参数被拼进 SQL 结构](web-generic-sqli-question-mark-placeholder-shift-injection.md) | verified | high | 2026-11-16 |
| [SQLite ATTACH DATABASE 写 PHP WebShell：代理 curl 拉取攻击者 SQL payload，堆叠注入落盘 dt.php 直接解析](web-generic-sqli-sqlite-attach-database-php-webshell-proxy-ssrf.md) | verified | medium | 2026-11-09 |
| [SQLite CVE-2015-7036：fts3_tokenizer 单参返回 tokenizer 指针、双参用 blob 覆盖 tokenizer 指针 → 新建 FTS3 表时劫持控制流](web-generic-sqli-sqlite-cve-2015-7036-fts3-tokenizer-pointer-leak-overwrite.md) | verified | medium | 2026-12-15 |
| [SQLite QoP 完整链：PHP7 密码窃取器后端 SELECT BodyRich FROM Notes 被 VIEW Notes 劫持 → heap_spray / override_simple_tokenizer / trigger_malicious_tokenizer 三段链 → RCE（QOP.py 生成）](web-generic-sqli-sqlite-qop-full-chain-php-password-stealer-c2.md) | verified | medium | 2026-12-15 |
| [SQLite UNION VALUES 绕过 SELECT 关键字过滤：无需 SELECT 生成 admin 行](web-generic-sqli-sqlite-union-values-select-filter-bypass.md) | verified | high | 2026-11-06 |
| [SQLite 堆叠注入 ATTACH DATABASE 写 EJS 模板：借模板 include 读取服务器文件](web-generic-sqli-sqlite-attach-database-write-template-include.md) | verified | high | 2026-11-07 |
| [SQLite 布尔盲注的大小写陷阱：LIKE 对 ASCII 不区分大小写，改用 hex(substr()) 或 GLOB 精确比较逐字符提取](web-generic-sqli-sqlite-blind-hex-glob-case-sensitive.md) | verified | high | 2026-12-20 |
| [SQLite 布尔盲注：%09 代替空格 + substr 二分提取 secret](web-generic-sqli-sqlite-boolean-blind-tab-bypass.md) | verified | high | 2026-11-06 |
| [SQLite 建表页 DDL 标识符注入：表名写 t AS SELECT sql [、类型写 ] FROM sqlite_master; 吞掉后续语句，借 CREATE TABLE AS SELECT 回显 schema 再拖 flag](web-generic-sqli-sqlite-ddl-create-table-as-select-identifier-injection.md) | verified | high | 2026-11-18 |
| [SQLite 恶意数据库文件的查询劫持：改 sqlite_master 的 DDL（须 create 开头），用同名 CREATE VIEW 替换目标表，把应用固定的 SELECT 变成攻击者控制的子查询](web-generic-sqli-sqlite-malicious-db-ddl-patch-view-query-hijack.md) | verified | medium | 2026-12-15 |
| [SQLite 搜索接口 tags 参数时间盲注：sqlmap 全自动拖库 dump 出未哈希的明文密码](web-generic-sqli-sqlite-tags-timeblind-sqlmap-plaintext-password.md) | verified | high | 2026-11-08 |
| [SQLite 注入 ATTACH DATABASE 写任意后缀 ASPX/PHP WebShell：报错泄露绝对路径，堆叠建表插入脚本代码，数据库文件被当脚本解析](web-generic-sqli-sqlite-injection-attach-database-arbitrary-ext-webshell.md) | verified | high | 2026-12-22 |
| [SQLite 注入借 OR (ID IS NULL) 钓出 NULL 主键行：0) OR (ID IS NULL) OR (1=2 闭合 AND 括号并令前支为假，base64 参数解码后直取 flag](web-generic-sqli-sqlite-null-row-or-is-null-parenthesis-bypass.md) | verified | medium | 2026-12-21 |
| [SQLite 注入写 WebShell 内容落地为空/不执行时改用 x'hex' BLOB 字面量：0x 是整数会报 hex literal too big，x'...' 按原始字节写入代码](web-generic-sqli-sqlite-hex-blob-literal-x-webshell-write.md) | verified | high | 2026-12-22 |
| [SQLite 注入数据提取：sqlite_master 的 sql 列即建表语句、group_concat/limit 与 replace 链清洗列名，无 sleep/if 时用 randomblob+CASE 造时间盲注](web-generic-sqli-sqlite-metadata-enumeration-randomblob-timeblind.md) | verified | high | 2026-11-18 |
| [SQLite 注入：%0a 绕过空格过滤、JOIN 子查询绕过逗号过滤，查 sqlite_master 取 flag](web-generic-sqli-sqlite-newline-join-comma-bypass.md) | verified | high | 2026-11-06 |
| [SQLite 自引用 replace/char Quine：Django raw() 后 assert 校验密码等于返回值时构造“输出等于自身源码”绕过](web-generic-sqli-sqlite-replace-char-quine-raw-assert.md) | verified | high | 2026-12-10 |
| [SQLite 黑名单盲注：abs(-2^63) 整数溢出作布尔 oracle，trim(hex()) 拼十六进制字符，replace/length 判子串](web-generic-sqli-sqlite-blacklist-abs-overflow-trim-hex-blind.md) | verified | high | 2026-12-14 |
| [sqlmap --os-shell 命令执行原理：按 DBMS 分流 xp_cmdshell / UDF / INTO OUTFILE 上传马，前置权限与失败条件](web-generic-sqli-sqlmap-os-shell-dbms-channel-principle.md) | verified | high | 2026-11-22 |
| [sqlmap 中转脚本绕过 SSL 证书错误与 WAF IP 封禁：本地转发 + 上游代理池 + 自定义编码](web-generic-sqli-sqlmap-relay-waf-ssl-bypass.md) | verified | high | 2026-11-16 |
| [sqlmap 多 tamper 串联绕过 WAF：按数据库类型组合大小写、注释、编码与等价改写](web-generic-sqli-sqlmap-tamper-chain-waf-bypass.md) | verified | high | 2026-11-16 |
| [sqlmap 打 JSON 注入点：body 内手动加 * 标记，并把 error_based.xml 中 convert() 报错 payload 的 level 3 降到 1](web-generic-sqli-sqlmap-json-star-mark-error-payload-level.md) | verified | high | 2026-11-20 |
| [sqlmap 自定义 tamper：%0a/*!12345select*/ 版本注释+换行充当空白，绕过 WAF 拖出后台账号哈希](web-generic-sqli-versioned-comment-newline-tamper-waf-bypass.md) | verified | medium | 2026-11-17 |
| [sqlmap 适配报错 Oracle 库：改 data/xml/queries.xml 替换 CAST/NVL/COUNT 等不兼容函数并修正查询语句](web-generic-sqli-sqlmap-oracle-queries-xml-function-replacement.md) | verified | high | 2026-11-11 |
| [stripslashes(trim()) 抵消全局 addslashes：登录/注册/找回密码处单引号重新逃逸的 SQL 注入](web-generic-sqli-stripslashes-cancel-addslashes.md) | verified | high | 2026-11-15 |
| [Struts2 自研 Tray 封装 repHashMap 不过滤：searchCode 直接拼接 LIKE 造成 SQL 注入](web-generic-sqli-struts2-tray-searchcode-concat.md) | verified | medium | 2026-11-07 |
| [TaoCMS 3.0.2 后台数据库备份 bulist 表名直接拼进 select * from：UNION 注入读任意数据并回显](web-generic-sqli-taocms-datastore-bulist-backup-table-union.md) | verified | high | 2026-11-14 |
| [taocms getlist/delist/update 多入口 SQL 注入：where/id 直接拼接，时间盲注与双引号 LIKE 注入](web-generic-sqli-taocms-getlist-delist-update-multi-sink.md) | verified | high | 2026-11-14 |
| [taocms 后台执行 SQL 功能滥用：Sql::excute 执行任意语句 + MySQL general_log_file 写 webshell](web-php-taocms-sql-exec-general-log-webshell.md) | verified | medium | 2026-11-14 |
| [TestLink 认证后 SQL 注入（dragdroptreenodes 的 nodeid 与 planUrgency 的 urgency）：PostgreSQL 堆叠注入改 users.role_id 提权，MySQL 下 sqlmap dump apiKey 伪造管理员](web-generic-sqli-testlink-nodeid-urgency-stacked-admin-takeover.md) | verified | medium | 2026-12-13 |
| [TheCarProject CMS cp/info.php 的 car_id 未加引号直拼数值型 SQL 注入：ROW(1,1)+floor(rand) 报错回显藏在 hidden 表单](web-generic-sqli-thecarproject-cp-info-carid-numeric-error-based.md) | verified | high | 2026-12-17 |
| [ThinkCMF 1.6.0 前台 dologin：extract($_POST) 任意变量注册预置 $where 数组，ThinkPHP 3.2 where() 数组 exp 分支表达式注入，PDO 堆叠多语句 UPDATE 任意表](web-generic-sqli-thinkcmf16-login-extract-post-where-exp-stacked-update.md) | verified | high | 2026-12-19 |
| [ThinkCMFX 2.2.3 前台文章编辑 edit_post SQL 注入：post[id][0]=bind 经 ThinkPHP 3.2 where 数组 bind 分支把 updatexml 带进 UPDATE 的 WHERE](web-generic-sqli-thinkcmfx-edit-post-bind-updatexml-injection.md) | verified | high | 2026-12-19 |
| [ThinkPHP 3 数组参数 exp 逃逸 where 条件：union select 绕过关键字黑名单读表](web-generic-sqli-thinkphp3-array-exp-union-blacklist-bypass.md) | verified | medium | 2026-11-08 |
| [ThinkPHP 3.2 交易系统 NewsController 前台 SQL 注入：I() 取 nid/fid 直拼 where 字符串，nid=8) 闭合括号 UNION ALL 回显](web-generic-sqli-thinkphp32-newscontroller-nid-where-string-concat.md) | verified | high | 2026-12-18 |
| [ThinkPHP 3.2.3 order() 数组 key/value 注入：parseOrder 原样拼接 ORDER BY](web-generic-sqli-thinkphp3-order-array-key-value-injection.md) | verified | medium | 2026-11-09 |
| [ThinkPHP 3.2.3 update bind 注入：id[]=bind 借 execute() 的 strtr 占位符替换把 SQL 片段带进 WHERE](web-generic-sqli-thinkphp32-update-bind-placeholder-strtr-injection.md) | verified | medium | 2026-11-09 |
| [ThinkPHP 3.2.3 where 数组运算符注入：IN/BETWEEN 正则未定界 + exp 分支直接拼接，OneThink 前台注入进后台](web-generic-sqli-thinkphp32-where-array-operator-unanchored-injection.md) | verified | high | 2026-11-21 |
| [ThinkPHP 3.2.3 某 CMS 参数检查 checkPost 递归丢键：id 传数组绕过 is_numeric 校验，经 (int)数组=1 / intval(数组)=1 跳过状态判断，where('id' => $orderId) 的 exp 数组条件注入](web-generic-sqli-thinkphp32-cms-checkpost-array-recursion-bypass-int-cast-exp-where-injection.md) | verified | high | 2026-12-21 |
| [ThinkPHP 3.2.3 查询构造器关键字方法注入：table/field/alias/join/union/group/having/comment/force 参数直接拼 SQL](web-generic-sqli-thinkphp32-query-builder-keyword-methods-injection.md) | verified | high | 2026-11-17 |
| [ThinkPHP 3.2.3 聚合函数参数与 setInc 步长注入：count($field)、setInc(step) 直接拼接 SQL](web-generic-sqli-thinkphp32-aggregate-setinc-param-injection.md) | verified | high | 2026-11-17 |
| [ThinkPHP 3.2.x find($options) 数组参数污染：cid[where] 字符串被 parseWhere 原样拼接形成 SQL 注入](web-generic-sqli-thinkphp32-find-options-where-string-injection.md) | verified | high | 2026-11-09 |
| [ThinkPHP 3.x where() 数组特殊键注入：_string/_complex 经 parseThinkWhere 原样拼入 WHERE](web-generic-sqli-thinkphp3-parsewhere-special-key-injection.md) | verified | high | 2026-11-09 |
| [ThinkPHP 5 < 5.1.25 聚合查询字段参数 SQL 注入：count/max/min/avg/sum 字段参数经 parseKey(strict) 加反引号、value() 按逗号 explode 直接拼进 COUNT(...)，无绑定占位符绕过原生 prepare 后用时间盲注取数](web-generic-sqli-thinkphp5-aggregate-field-param-native-prepare-blind.md) | verified | high | 2026-12-20 |
| [ThinkPHP 5 filterExp() 运算符黑名单漏掉 NOT LIKE：input() 取到的 not like 不追加空格，原样作为 where 表达式进入 Builder 的 NOT LIKE 分支导致 SQL 注入](web-generic-sqli-thinkphp5-filterexp-not-like-operator-blacklist-sqli.md) | verified | medium | 2026-12-22 |
| [ThinkPHP 5.0 where 数组 BETWEEN 分支注入：全局 think_filter 只对恰为运算符的参数值追加空格，BETWEEN 正则未锚定且 val[0] 未经 parseValue 直接拼接](web-generic-sqli-thinkphp50-where-array-between-branch-quote-escape.md) | verified | high | 2026-12-14 |
| [ThinkPHP 5.0.13-5.0.15 Builder::parseData inc/dec 数组注入：$val[1] 被当作增量字段表达式直接拼接进 INSERT/UPDATE](web-generic-sqli-thinkphp5-parsedata-inc-dec-array-injection.md) | verified | high | 2026-11-17 |
| [ThinkPHP 5.0.9 where('id','in',$ids) 的 IN 查询数组键注入：input('ids/a') 的数组键被拼进 PDO 占位符名 :where_id_in_<键>，原生预编译在 prepare 阶段由 updatexml 报错回显 user()/database()（子查询不可用）](web-generic-sqli-thinkphp509-where-in-array-key-placeholder-injection.md) | verified | high | 2026-12-20 |
| [ThinkPHP 5.1.23 之前 order() 接受数组时 key 进 field() 拼接：parseDataBind 铸入 :data__ 前缀后用反引号逃逸报错注入（CVE-2018-16385）](web-generic-sqli-thinkphp5-order-array-key-field-injection.md) | verified | high | 2026-11-08 |
| [ThinkPHP 查询数组 raw 键原样拼接：前台订单/客服/查单接口 where['raw'] 用户输入报错 SQL 注入](web-generic-sqli-thinkphp-where-raw-array-fragment-injection.md) | verified | high | 2026-11-09 |
| [ThinkPHP5 Db::name()->where 直接字符串拼接 PUT id/username：id 无引号、username 单引号内双注入点](web-generic-sqli-thinkphp-db-where-string-concat-put-id-username.md) | verified | high | 2026-11-15 |
| [ThinkPHP5.0 where() 字符串条件拼接注入（Hsycms prevNext）：/news/<id> 路由的 id 拼入 where("id < {$id} ...") 时间盲注](web-generic-sqli-thinkphp-prevnext-where-string-id-route-time-blind.md) | verified | high | 2026-12-15 |
| [TinyShop 后台 goods.php set_online：id 经数组 implode 后直拼 `where("id in($id)")` 无过滤，数字型 `)` 闭合时间盲注（`12) and if(1=1,sleep(3),0)#`）](web-generic-sqli-tinyshop-admin-goods-set-online-id-where-in-time-blind.md) | verified | high | 2026-12-16 |
| [Tmall_demo 五处 MyBatis ORDER BY ${orderUtil.orderBy} 排序注入：OrderUtil 透传 orderBy，sqlmap 时间盲注打通](web-generic-sqli-tmall-orderutil-orderby-mybatis.md) | verified | high | 2026-12-10 |
| [TPshop 供应商后台 ajaxGoodsList 把 brand_id/is_on_sale/key_word 拼进 where 字符串：供应商登录后 SQL 注入，sqlmap 直取库表](web-generic-sqli-tpshop-supplier-goods-ajax-where-concat.md) | verified | high | 2026-12-14 |
| [TPshop 供应商后台 ajaxGoodsList 的 orderby1/orderby2 裸拼进 ORDER BY：反引号包字段、方向参数无白名单的排序注入](web-generic-sqli-tpshop-supplier-goods-ajax-orderby-concat.md) | verified | medium | 2026-12-14 |
| [TPshop 供应商后台 delGoodsImages 的 filename 直接拼入 where 字符串：DELETE 型 SQL 注入（登录供应商后 sqlmap 跑库）](web-generic-sqli-tpshop-supplier-delgoodsimages-filename-delete.md) | verified | high | 2026-12-14 |
| [TPshop 前台 Goods 的 sort/sort_asc 裸拼 ORDER BY：home/mobile 的 goodsList/search 排序注入，sort_asc 追加 BIGINT 溢出报错子查询逐库表列取数](web-generic-sqli-tpshop-goods-sort-sort-asc-orderby-injection.md) | verified | medium | 2026-12-22 |
| [TPshop 前台 home/api/shop 的 longitude/latitude 拼进 ThinkPHP field() 表达式 SQL 注入：未授权 UNION 回显 user()/database()/tp_admin 密码哈希](web-generic-sqli-tpshop-home-api-shop-field-longitude-union.md) | verified | high | 2026-12-16 |
| [TPshop 前台 mobile/index/index2 的 id 参数未过滤直拼 where 字符串：未授权 SQL 注入，sqlmap 直取库表](web-generic-sqli-tpshop-mobile-index2-id-where-concat.md) | verified | high | 2026-12-14 |
| [TuziCMS 后台多个控制器 where("id=$id") 字符串拼接 SQL 注入：extractvalue 报错回显库用户](web-generic-sqli-tuzicms-manage-id-where-concat.md) | verified | high | 2026-11-16 |
| [UPDATE SET 对同一字段重复赋值时后者生效：更新型注入点追加 field1=(子查询) 即可用查询结果覆盖字段](web-generic-sqli-mysql-update-duplicate-assignment-subquery.md) | verified | medium | 2026-12-14 |
| [UPDATE 注入用重复列赋值覆盖应用自己写入的 filepath：追加 ,filepath='/绝对路径',username='x 绕开拼接后缀，SQLite 任意文件读取](web-generic-sqli-update-duplicate-assignment-override-app-filepath-arbitrary-read.md) | verified | high | 2026-12-19 |
| [UPDATE 的 SET 子句直接把表单字段拼进语句：在某个赋值项里用单引号闭合后追加 ,列=值 WHERE 条件-- ，一次请求批量改写全表签约状态](web-generic-sqli-update-set-clause-extra-assignment.md) | verified | medium | 2026-11-08 |
| [urlencoded 请求体按 Content-Type 声明的 IBM037 编码：WAF 按 ASCII/UTF-8 匹配不到 SQL 关键字，Django/uWSGI 按 charset 解码还原注入](web-generic-sqli-charset-ibm037-urlencoded-body-waf-bypass.md) | verified | medium | 2026-12-10 |
| [UsualToolCMS 8.0 前台微信支付回调 notify.php：php://input XML 的 out_trade_no 直入 SQL，双层嵌套可时间盲注拖库](web-generic-sqli-usualtool-wechat-notify-xml-out-trade-no.md) | verified | high | 2026-12-14 |
| [UsualToolCMS 前台 paypal/index.php 的 no 参数漏掉 sqlcheck：trim($_GET['no']) 直接拼入 WHERE ordernum='$no'，延时注入 (select 1 from (select sleep(n))a)](web-generic-sqli-usualtoolcms-paypal-no-unfiltered-blind.md) | verified | high | 2026-12-15 |
| [vBulletin 5.5.6pl1/5.6.0pl1/5.6.1pl1 之前 nodeId[nodeid] 未授权 UNION SQL 注入（CVE-2020-12720）：cleaner TYPE_NOCLEAN 把 nodeid 原样拼进 WHERE](web-generic-sqli-vbulletin-nodeid-unauth-union-noclean.md) | verified | high | 2026-11-22 |
| [WAF multipart 解析差异绕过：Content-Type 切换与 boundary 混淆下的 SQL 注入](web-generic-sqli-waf-multipart-parser-differential-bypass.md) | verified | medium | 2026-11-13 |
| [WAF 只查一种请求方法或参数来源：换 method（任意方法名按 GET 取参）与换来源（Cookie / $_REQUEST / Request() 合并取值）绕过 SQLi 过滤](web-generic-sqli-request-source-method-switch-waf-bypass.md) | verified | medium | 2026-12-21 |
| [WAF 拦 where/union/order by/and/or 且引号不可用：用 sum(col=CHAR(...)) 条件计数、group_concat(if(cond,col,NULL)) 拼多行、extractvalue 报错回显，无 where 完成 MySQL 取数](web-generic-sqli-mysql-nowhere-aggregate-sum-groupconcat-waf-bypass.md) | verified | high | 2026-12-25 |
| [WAF 注释变体过滤缺口：只拦 %23%0a 时改用 %2d%2d%0a（-- 加换行）拆分关键字绕过 SQL 注入检测](web-generic-sqli-waf-comment-form-gap-newline-bypass.md) | verified | low | 2026-12-22 |
| [wangmarket 后台 SQL 注入：/plugin/dataDictionary/tableView.do 的 tableName 绕过自研 filter 字典，直接拼进 INFORMATION_SCHEMA 查询](web-generic-sqli-wangmarket-datadictionary-tablename.md) | verified | high | 2026-12-12 |
| [waychar 报名系统 0.30 controller/ajax.php 四处未过滤拼接：登录/找回密码/改密/活动详情 SQL 注入](web-generic-sqli-waychar-ajax-controller-multi-action-concat.md) | verified | high | 2026-11-18 |
| [waychar 报名系统 0.30 后台会员列表 mobi 注入：管理员会话下两列 UNION 注出数据](web-generic-sqli-waychar-admin-user-list-mobi-union.md) | verified | high | 2026-11-18 |
| [WeGIA 3.6.1 Atendido_ocorrenciaControle id_memorando 认证后 SQL 注入（CVE-2026-23723）](web-generic-sqli-wegia-atendido-ocorrencia-id-memorando.md) | verified | high | 2026-11-05 |
| [WeiPHP 5.0 前台 SQL 注入：Material 控制器 title 未过滤拼进 LIKE 与 M()->query](web-generic-sqli-weiphp5-material-title-like-concat.md) | verified | medium | 2026-11-12 |
| [WeiPHP wp_where() 信任用户可控 exp 数组：bind_follow 未授权报错 SQL 注入](web-generic-sqli-thinkphp-where-exp-array-injection.md) | verified | high | 2026-11-05 |
| [WeKnora Agent database_query 工具 SQL 注入：注释替代空白绕过表名正则，pg_read_file 读取数据库服务器文件（CVE-2026-22687）](web-generic-sqli-weknora-database-query-comment-bypass-file-read.md) | verified | medium | 2026-11-06 |
| [WeKnora SQL 校验器未递归 ArrayExpr/RowExpr：PostgreSQL 函数黑名单绕过经大对象写 .so 实现 RCE（CVE-2026-30860）](web-generic-sqli-weknora-arrayexpr-validator-bypass-lo-rce.md) | verified | high | 2026-11-06 |
| [WKCMS 文库系统 name_exists/email_exists 字符串拼接：前台 ajax 账号校验与注册封禁处 time-based SQL 注入](web-generic-sqli-wkcms-name-exists-ajax-frontend-concat.md) | verified | medium | 2026-11-16 |
| [WordPress 1.5.1.1 的 /?cat= 未过滤拼接：order by 探列 → UNION 回显 database() → group_concat 用 0x2d 分隔拖 wp_users（含 user_level）](web-generic-sqli-wordpress-151-cat-union-dump-wp-users.md) | verified | high | 2026-11-08 |
| [WordPress 4.8.2 补丁把不支持的 %4s 令牌转义为 %%4s 字面量：它不再吃掉参数，后续 %d 错位取到用户可控的 $_GET['name']，可控制查询里的 user_id](web-generic-sqli-wordpress-482-patch-width-token-escape-arg-shift-d.md) | verified | medium | 2026-12-22 |
| [WordPress author 权限经 wp-admin/upload.php action=delete 触发 delete_metadata double prepare SQL 注入：%1$%s 载荷预置在 _thumbnail_id（XML-RPC ≤4.7.4 或 Importer 插件），media 参数经 %d 尽力转换后盲注](web-generic-sqli-wordpress-author-upload-media-delete-double-prepare-thumbnail-id.md) | verified | medium | 2026-12-22 |
| [WordPress Automatic <3.92.1 csv.php 未授权 SQL 注入（CVE-2024-27956）：auth=%00 + integ=md5(q) 绕过并 INSERT 管理员](web-generic-sqli-wordpress-automatic-csv-unauth-cve-2024-27956.md) | verified | high | 2026-11-09 |
| [WordPress Form Maker 1.13.3（CVE-2019-10866）ORDER BY 时间盲注：asc_or_desc 经 stripslashes+esc_html 后直接拼入 ORDER BY，括号/逗号/子查询未被过滤，CASE WHEN + sleep 提取 user()；1.13.4 限制 desc/asc 修复](web-generic-sqli-wordpress-form-maker-asc-or-desc-orderby-time-blind.md) | verified | high | 2026-12-15 |
| [WordPress LayerSlider ls_get_popup_markup 的 id[where] 数组参数未授权 SQL 注入（CVE-2024-2879）：esc_sql 转义循环显式跳过 where 键](web-generic-sqli-wordpress-layerslider-popup-markup-where-array.md) | verified | high | 2026-11-09 |
| [WordPress uListing 插件 get_comment 把 GET 的 user_id 直拼 where_raw：注释列表接口时间盲注（CVE-2025-25151）](web-generic-sqli-wordpress-ulisting-get-comment-user-id-where-raw.md) | verified | high | 2026-12-12 |
| [WordPress Ultimate Member 2.8.2 um_get_members sorting 参数时间盲注（CVE-2024-1071）：exploit 取 nonce/directory_id + sqlmap dump wp_users](web-generic-sqli-wordpress-ultimate-member-sorting-cve-2024-1071.md) | verified | high | 2026-11-08 |
| [WordPress WPDB::prepare 的 $query 进入 vsprintf 格式串：%1$s 位置参数复读先前参数、%1$c 用整数 39 生成单引号，在 IN(...) 片段处完成 SQL 注入](web-generic-sqli-wordpress-wpdb-prepare-vsprintf-positional-c-arg.md) | verified | medium | 2026-12-22 |
| [WordPress 插件 ORDER BY 裸拼时间盲注：ORDER BY 子查询 SLEEP 逐字符提取管理员哈希（CVE-2026-9179）](web-generic-sqli-wordpress-plugin-order-by-time-blind.md) | verified | high | 2026-11-05 |
| [WordPress 核心 meta.php 的 double prepare：meta_value=" %s " 在内层 prepare 后残留活 %s，外层 prepare 再用数组 meta_key=["dump"," OR 1=1 /*"] 展开填第二个 %s 注入](web-generic-sqli-wordpress-double-prepare-meta-value-percent-s.md) | verified | medium | 2026-12-22 |
| [WordPress 核心 WP_Query tax_query terms SQL 注入（CVE-2022-21661）：clean_query/transform_query 提前 return 让原始字符串进入 IN()](web-generic-sqli-wordpress-wp-query-tax-query-cve-2022-21661.md) | verified | high | 2026-11-16 |
| [WP Fastest Cache <1.2.2 未授权 SQL 注入（CVE-2023-6063）：wordpress_logged_in Cookie 用户名直拼进 SQL](web-generic-sqli-wp-fastest-cache-logged-in-cookie-cve-2023-6063.md) | verified | high | 2026-11-12 |
| [wuzhicms api/uc.php 的 code 参数用默认 UC_KEY 做 authcode 解密与 parse_str：synlogin 分支 username 直拼 SQL 报错注入](web-generic-sqli-wuzhicms-uc-php-authcode-code-synlogin-username.md) | verified | high | 2026-12-18 |
| [wuzhicms db 封装 get_list/get_one/delete 直接拼接 where 且 query 报错回显：后台会员组/广告/来源管理与前台短信校验四处报错注入](web-generic-sqli-wuzhicms-get-list-where-concat-multi-entry.md) | verified | high | 2026-11-14 |
| [X-Forwarded-For 写入短信失败日志 INSERT：触发短信天级流控后日志落库导致报错注入](web-generic-sqli-xff-sms-failure-log-insert.md) | verified | high | 2026-11-16 |
| [X-Forwarded-For 写入管理员登录日志 INSERT：getIp 盲信请求头导致登录接口时间盲注](web-generic-sqli-xff-admin-login-log-insert-timeblind.md) | verified | medium | 2026-12-13 |
| [xdcms 3.0.1 会员登录 safe_html 黑名单大小写绕过：username 单引号逃逸 + updatexml 报错注入读出 admin 表](web-generic-sqli-xdcms-safe-html-blacklist-case-bypass-error-injection.md) | verified | high | 2026-11-17 |
| [XFire SOAP 参数直落 SQL 文本：预编译执行拼接语句导致未授权 SQL 注入（MSSQL 延时验证）](web-java-framework-xfire-soap-parameter-sql-injection.md) | verified | high | 2026-11-08 |
| [xhcms 白盒审计：登录/留言/内容/栏目编辑四处拼接 SQL，updatexml 报错回显读库（含 addslashes 后未过滤 UPDATE）](web-generic-sqli-xhcms-multi-point-updatexml-error-injection.md) | verified | high | 2026-11-14 |
| [xp_cmdshell 被拦时用 xp_dirtree 递归列目录定位 Web 站点绝对路径](web-generic-sqli-mssql-xp-dirtree-webroot-enumeration.md) | verified | high | 2026-11-08 |
| [YOUKE365 会员文章 saveadd 的 art_title/copy_from/copy_url 未转义直接拼进 SELECT/INSERT：censor_words 只是关键词过滤，burp 补上 cate_id 后 art_title=…' or sleep(5)# 可时间盲注](web-generic-sqli-youke365-member-article-title-copy-from-copy-url-insert.md) | verified | high | 2026-12-20 |
| [YOUKE365 会员登录 login 的 open_id 未转义拼进 Db->update 的 SET 子句：open_id=123',user_type='admin'# 改写 yk365_users.user_type 直接进管理员后台](web-generic-sqli-youke365-member-login-open-id-update-set-user-type-admin.md) | verified | high | 2026-12-20 |
| [YOUKE365 留言 feedback 的 I() 默认 htmlspecialchars 不带 flags：单引号未转义拼进 INSERT，fb_nick 闭合 VALUES 元组用 extractvalue 报错注入（留言仅管理员可见且报错被屏蔽，利用受限）](web-generic-sqli-youke365-feedback-htmlspecialchars-default-single-quote-insert.md) | verified | high | 2026-12-20 |
| [YunyeCMS 2.0.2 前台加密 Cookie userid 可伪造：解码后拼入 SQL 数字上下文报错注入（含 sqlmap tamper）](web-generic-sqli-yunyecms-cookie-userid-forgery-frontend-injection.md) | verified | high | 2026-12-14 |
| [YunyeCMS 2.0.2 后台编辑接口只过滤名称参数：id 仅 empty 检查拼入 COUNT/UPDATE 造成注入与盲注](web-generic-sqli-yunyecms-admin-edit-partial-filter-id-injection.md) | verified | high | 2026-12-14 |
| [YXcms 碎片删除 delid[] 经 implode 拼进 id in (...) 字符串 WHERE：后台 DELETE 语句注入，load_file UNC 路径 DNSLOG 外带](web-generic-sqli-yxcms-fragment-delid-in-string-where-dnslog.md) | verified | high | 2026-11-16 |
| [YzmCMS V5.7 会员订单搜索 t_type 字符串直接拼入 WHERE：数组才走预处理、字符串跳过导致时间盲注（需 yzm_order 有订单行）](web-generic-sqli-yzmcms-order-search-t-type-time-blind.md) | verified | high | 2026-11-22 |
| [Zabbix 2.2.x/3.0.0–3.0.3 jsrpc.php profileIdx2 报错注入：读 users/sessions 表取 zbx_sessionid，Cookie 伪造进后台用 Script 反弹 shell](web-generic-sqli-zabbix-jsrpc-profileidx2-session-script-getshell.md) | verified | high | 2026-12-14 |
| [ZBZCMS make.php art 参数直接拼接数字型 SQL：sqlmap 实测布尔与时间盲注（t/php/art 三参路由，$art 进 WHERE id）](web-generic-sqli-zbzcms-make-php-art-id-blind-injection.md) | verified | high | 2026-11-16 |
| [ZBZCMS 多处 SQL 注入：api/caiji.php 的 lanmu 时间盲注，common/php/ajax.php 的 run=ad/dj id 联合注入（9 列与 1 列两条回显）](web-generic-sqli-zbzcms-caiji-ajax-id-multi-point-injection.md) | verified | high | 2026-11-16 |
| [zfaka 订单查询 X-Forwarded-For SQL 注入：getClientIP 信任 XFF 首值拼入 WHERE，堆叠注入写管理员](web-generic-sqli-zfaka-xff-order-query-stacked-admin-insert.md) | verified | medium | 2026-11-17 |
| [ZhiCms 前台 cheaps key SQL 注入：双重 urldecode 绕过 arg() 的 ENT_QUOTES 转义，PDO prepare 下可堆叠](web-generic-sqli-zhicms-cheaps-key-urldecode-stacked.md) | verified | high | 2026-11-11 |
| [ZTJmessage CMS 后台 edituser 菜单 id 时间盲注：location 动态包含 edituser.Menu.php 后 sel 直拼 WHERE id](web-generic-sqli-ztjmessage-admin-edituser-id-time-blind.md) | verified | medium | 2026-11-15 |
| [ZTJmessage 前台留言回复 ReplyContent 无过滤拼入 UPDATE：借 Replyinputkey 流程做时间盲注](web-generic-sqli-ztjmessage-reply-content-update-time-blind.md) | verified | high | 2026-11-15 |
| [ZZCMS 201910 admin/ask.php askbigclassid Cookie 注入：parentid= 裸拼接，UNION 结果回显到 option 标签](web-generic-sqli-zzcms-ask-cookie-union-option.md) | verified | medium | 2026-11-16 |
| [ZZCMS 8.2 user/del.php 的 POST tablename 直拼 FROM 子句：表名位置无引号，addslashes/htmlspecialchars 无效，空表 payload 失效时用 where id=999999999 union select 1,2 and if(...,sleep(3),1)# 时间盲注](web-generic-sqli-zzcms-del-php-tablename-unquoted-union-timeblind.md) | verified | high | 2026-12-21 |
| [zzcms adv2.php 前台整型注入：UPDATE 目标行不存在时用位或强制求值的时间盲注](web-generic-sqli-zzcms-adv2-update-bitwise-or-time-blind.md) | verified | high | 2026-11-12 |
| [ZZCMS ajax/zs.php cookie pxzs 直接拼入 ORDER BY：无引号注入，sqlmap 布尔/时间盲注](web-generic-sqli-zzcms-ajax-zs-cookie-pxzs-orderby.md) | verified | high | 2026-12-14 |
| [ZZCMS dl/dl_sendmail.php 对 POST 内容先 stripfxg() 还原全局转义再拼 SQL：addslashes/HTML 实体被解开等于无过滤，直接 POST 语句注入](web-generic-sqli-zzcms-dl-sendmail-stripfxg-restore-injection.md) | verified | medium | 2026-12-20 |
| [ZZCMS showcookiezs 把 cookie zzcmscpid 拼入 id in(...)：经模板标签 {#showcookiezs} 从 zs/search、zs_list 触发的 cookie 注入](web-generic-sqli-zzcms-showcookiezs-cookie-cpid-in-union.md) | verified | medium | 2026-12-14 |
| [ZZCMS user/check.php 用 getip() 拼 SQL：Client-IP 头伪造即可注入（所有 include check.php 的页面）；无回显时借 /user/manage.php 表单回显，UPDATE address=(select …) 把查询结果写库读回](web-generic-sqli-zzcms-check-getip-client-ip-form-readback.md) | verified | medium | 2026-12-20 |
| [ZZCMS zt/top.php 把 Host 头拼入 userdomain 查询：任意包含 top.php 的页面可经 Host 头做 UNION/时间盲注](web-generic-sqli-zzcms-top-http-host-userdomain-union.md) | verified | high | 2026-12-14 |
| [ZZCMS 用户中心 markit 把 REQUEST_URI 拼进 INSERT：/user/del.php 触发非法操作记录写入，查询串闭合单引号后 /**/and/**/if(...,sleep(10),1))# 做时间盲注](web-generic-sqli-zzcms-markit-request-uri-insert-time-blind.md) | verified | high | 2026-12-16 |
| [ZZCMS 登录校验 SQL 注入：getip() 信任 X-Forwarded-For 拼进 UPDATE loginip，用户名/密码也直拼，sqlmap 拖库取数据库口令](web-generic-sqli-zzcms-logincheck-getip-xff-update-injection.md) | verified | medium | 2026-12-14 |
| [ZzzCMS v1.7.5 前台 SQL 注入：sms_list.php 的 id 传成嵌套数组，db_cond_to_sqladd 把内层键名原样拼进 DELETE 的 WHERE 条件](web-php-sqli-zzzcms-sms-list-db-delete-nested-array-key.md) | verified | high | 2026-12-14 |
| [zzzphp 1.7.4 前台路由 ?news/<cid> 弱类型比较 >0 通过后直接拼接 SQL：用 7>sleep() 等构造无空格时间盲注](web-generic-sqli-zzzphp-front-route-cid-weak-compare-time-blind.md) | verified | high | 2026-12-14 |
| [zzzphp 1.7.4 后台 REQUEST_URI 取参 + danger_key 黑名单下的时间盲注：无空格/等号/斜线时用 ord、<>、括号与 [dbpre] 构造](web-generic-sqli-zzzphp-request-uri-blacklist-constrained-time-blind.md) | verified | high | 2026-12-14 |
| [zzzphp 1.7.5 黑名单升级后的时间盲注绕过：htmlspecialchars 禁 <> 改用 like()/in()，sleep 被过滤改用 BENCHMARK，前后台继续拖密码](web-generic-sqli-zzzphp-1-7-5-danger-key-bypass-benchmark-like-in.md) | verified | high | 2026-12-14 |
| [zzzphp 后台 save.php save_content：c_content 转义后被 c_pagedesc 继承并 html_info 还原，db_insert 堆叠 SQL 注入](web-generic-sqli-zzzphp-save-content-pagedesc-second-order-stacked.md) | verified | high | 2026-11-17 |
| [万户 ezOFFICE receivefile_gd.jsp recordId 未授权 SQL 注入：HashMap→EJB→wf_onlineuser 删除语句拼接](web-generic-sqli-whir-ezoffice-receivefile-gd-recordid.md) | verified | high | 2026-11-07 |
| [万户OA 三处 JSP 拼接 SQL 注入：statDate/numId/RecordID 直入查询](web-generic-sqli-whir-ezoffice-jsp-concat-three.md) | verified | high | 2026-11-07 |
| [业务豁免参数 operType=132 使 SQL 注入过滤器整体放行](web-generic-sqli-business-exemption-param-filter-bypass.md) | verified | high | 2026-11-04 |
| [东胜物流 CompanysSysDeptGridSource.aspx LINKID 参数直拼 MSSQL：read=exist 下 WAITFOR 时间盲注，延迟来自前置查询而非展示的 GetCells SQL](web-generic-sqli-dongsheng-companyssysdeptgridsource-linkid-concat.md) | verified | medium | 2026-12-13 |
| [东胜物流系统三处 SQL 注入：modulename/optype/attrid 参数直拼 MSSQL](web-generic-sqli-dongsheng-logistics-multi-entry-concat.md) | verified | medium | 2026-11-06 |
| [主机类 WAF 单注释解析缺陷：关键字间单个 /**/ 被拦时连写多个 /**/（/**//**/）即可绕过 SQL 注入检测](web-generic-sqli-host-waf-multi-comment-bypass.md) | verified | low | 2026-12-22 |
| [主机防护 WAF 版本注释数字规则绕过：union/*!23000select*/ —— 5 位版本号前两位 <50、第二位非 0、后三位为 0 即可绕过 union select/select from 拦截](web-generic-sqli-host-waf-versioned-comment-digit-rule-bypass.md) | verified | medium | 2026-12-22 |
| [九垠赢系统 QueryConfig/DeleteIn 参数拼接导致 Oracle 删除型 SQL 注入](web-generic-sqli-jiuyin-queryconfig-deletein-oracle.md) | verified | high | 2026-11-05 |
| [二次注入：恶意数据先安全入库，后续读取拼接时触发 SQL 注入](web-generic-sqli-second-order-injection.md) | verified | medium | 2026-11-05 |
| [二次注入：注册 username 经 addslashes 入库后还原为 `admin' or 1#`，登录把数据库回读值写入 `$_SESSION['username']`，user.php 直接拼进 `WHERE username='...'` 查出全部文章](web-generic-sqli-session-username-db-value-second-order-or-one.md) | verified | high | 2026-12-16 |
| [云 WAF 推理式绕过：版本注释内嵌 %0a 配合 select all/distinct 变体，union/*!50000select%0aall*/ 绕过 union select 拦截](web-generic-sqli-cloud-waf-versioned-comment-newline-select-all-bypass.md) | verified | medium | 2026-12-22 |
| [云 WAF 检测引擎对高字节字符失效：在 %23 与 %0A 之间插入 emoji 或任意 ASCII>127 字符绕过 SQL 注入拦截](web-generic-sqli-waf-nonascii-emoji-detection-bypass.md) | verified | medium | 2026-12-22 |
| [云时空ERP /slogin/service?service=db.select 未授权原始 SQL 执行：params 内 sql 直入 executeQuery，非 SELECT 还走 {call} 拼接](web-generic-sqli-yunshikong-erp-slogin-service-db-select-raw-sql.md) | verified | high | 2026-11-11 |
| [云时空ERP /sys/user/validateLoginName 未授权 MyBatis ${value} 注入：findUniqueByProperty + statementType=STATEMENT，boolean 回显只能盲注](web-generic-sqli-yunshikong-validate-loginname-mybatis-dollar-statementtype-blind.md) | verified | medium | 2026-11-11 |
| [云网OA /oa/setup/checkPool 的 database 参数按版本分支直接拼进 INFORMATION_SCHEMA 查询：extractvalue 报错注入回显](web-generic-sqli-cloudweb-oa-checkpool-database-version-gate-concat.md) | verified | high | 2026-12-12 |
| [云锁 WAF 下 union 无法绕过时转时间盲注：嵌套版本注释判列、函数名与括号拆开、%53elect 藏 select](web-generic-sqli-yunsuo-versioned-comment-time-blind-bypass.md) | verified | high | 2026-12-14 |
| [云锁 WAF 检测长度限制绕过：超长垃圾数据填充使 POST/GET 注入数据越过检查范围](web-generic-sqli-yunsuo-garbage-padding-length-bypass.md) | verified | medium | 2026-12-13 |
| [云锁 WAF 注入绕过：嵌套版本注释拆分 order by/union select、注释隔开函数名与括号绕过 updatexml 拦截](web-generic-sqli-yunsuo-versioned-comment-nested-keyword-split-bypass.md) | verified | high | 2026-12-13 |
| [从后台 JS 挖出未授权接口 GetAllOrgList：单引号 500、双写单引号正常确认 PostgreSQL 堆叠注入](web-generic-sqli-js-hidden-endpoint-getallorglist-postgres-stacked.md) | verified | high | 2026-11-17 |
| [从访问日志/pcap 按响应差异还原布尔盲注：ord/substr ASCII 逐字符提取](web-generic-sqli-blind-log-pcap-response-length-recovery.md) | verified | high | 2026-11-07 |
| [以“正常/异常回显”为布尔 oracle 的 EXISTS+left() 盲注提取密码](web-generic-sqli-exists-left-boolean-oracle.md) | verified | high | 2026-11-04 |
| [伪静态 .html 路径参数注入：sqlmap 用 * 标记注入点拿到后台管理员凭据](web-generic-sqli-pseudo-static-html-path-parameter-sqlmap-asterisk.md) | verified | medium | 2026-11-18 |
| [信呼OA 2.6.5 前台 SQL 注入：openkqjAction 重写 initAction 绕过 openkey，ccid 直拼 kqjcmdModel::savefingerprint](web-generic-sqli-xinhu-kqjcmd-savefingerprint-openkqj-unauth.md) | verified | high | 2026-11-07 |
| [信呼OA getmfilvAction：fname 先 base64decode 后被 insert 拼进 filename，绕过全局黑名单做时间盲注](web-generic-sqli-xinhu-getmfilv-fname-base64-insert.md) | verified | medium | 2026-11-08 |
| [信呼OA openapi opendkq zktime：Host 头伪造绕过 openkey 校验，JSON 的 sn 直拼 insert 形成前台 SQL 注入](web-generic-sqli-xinhu-opendkq-zktime-sn-insert.md) | verified | high | 2026-11-08 |
| [信呼OA openbase querydata：basemodenum 经 flowModel→initbase 拼进 `num` 条件，Host 头绕过校验的前台 SQL 注入](web-generic-sqli-xinhu-openbase-querydata-basemodenum-initbase.md) | verified | medium | 2026-11-08 |
| [信呼OA v2.6.3 备份恢复 huifdatanewAjax：JSON 里的 createsql 被 db->query 直接执行，adminid=1 可任意 SQL](web-generic-sqli-xinhu-beifen-huifdatanew-createsql-arbitrary-sql.md) | verified | high | 2026-11-08 |
| [信呼OA v2.7.0 前台 SQL 注入：setwxqyAction 对 base64decode(shouji/userid) 直接拼入 getone](web-generic-sqli-xinhu-setwxqy-base64-mobile-getone.md) | verified | high | 2026-11-07 |
| [信呼OA 前台未授权 SQL 注入：uploaw 上传类覆盖 initAction 去掉鉴权，上传文件名经 uploadback 拼进 insert](web-generic-sqli-xinhu-uploaw-upload-filename-unauth-insert.md) | verified | high | 2026-12-10 |
| [信呼OA 后台 base64 参数绕过全局过滤：inputAction actstr 与 tableAction dz 两处 SQL 注入](web-generic-sqli-xinhu-base64-filter-bypass-admin-actions.md) | verified | high | 2026-11-07 |
| [信息函数被禁时的 MySQL 布尔盲注：@@datadir 系统变量取数 + 1/(expr-N) 除零 oracle + from..for 免逗号](web-generic-sqli-function-blocked-datadir-division-boolean-blind.md) | verified | medium | 2026-12-10 |
| [全局变量注册覆盖 $limit_words 替换表：str_replace 删掉 addslashes 对 %00 与单引号生成的 `\0\` 序列，还原裸单引号做 updatexml 报错注入](web-generic-sqli-variable-overwrite-str-replace-table-addslashes-nul-bypass.md) | verified | high | 2026-12-20 |
| [关键字正则过滤后 toUpperCase 拼进 SQL：用 ı/ſ 等 Unicode 字符折叠成 UNION SELECT 绕过关键字黑名单](web-generic-sqli-unicode-casefold-after-filter-touppercase.md) | verified | high | 2026-12-14 |
| [删 install.lock 重装 + 安装向导数据库地址可控：填攻击者恶意 MySQL 服务端，LOAD DATA LOCAL INFILE 读取 Web 服务器文件（/etc/services 等）](web-generic-sqli-tinyshop-reinstall-dbhost-rogue-mysql-localfile-read.md) | verified | medium | 2026-12-16 |
| [前端 JS 暴露的 Identity_Get 未授权接口：单引号报错确认 Oracle 字符串型注入并 UNION 取数](web-generic-sqli-frontend-js-hidden-identity-get-oracle-union.md) | verified | medium | 2026-11-08 |
| [前端 RSA 公钥加密登录密码：从 /config 取公钥自行加密 SQL 注入串，布尔比较查询直接登录绕过](web-generic-sqli-rsa-public-key-encrypted-password-login-bypass.md) | verified | high | 2026-12-13 |
| [前端 RSA 加密 JSON 登录请求的 SQL 注入：复刻 username/password/ts 封装并写 sqlmap tamper，时间盲注拖库](web-generic-sqli-rsa-json-envelope-sqlmap-tamper-time-blind.md) | verified | high | 2026-12-25 |
| [前端 SM4-ECB 全参数统一加密下的 SQL 盲注：从 base.js/运行时断点取 secretkey/iv，用 Java jar 或 execjs 复刻加密后按响应长度盲注](web-generic-sqli-sm4-ecb-all-params-encrypted-blind.md) | verified | high | 2026-11-21 |
| [前缀正则未锚点 + 跨参数 /* */ 注释：price_op 以 < 开头通过白名单、limit 处 */ 收口，注释掉固定 ORDER BY/LIMIT 后在 LIMIT 位 UNION 注入](web-generic-sqli-prefix-regex-cross-param-comment-union-limit.md) | verified | high | 2026-12-10 |
| [加盐哈希登录点的 UNION 万能密码：注入同时控制 password 与 encrypt 字段绕过口令校验](web-generic-sqli-union-salted-hash-universal-password.md) | verified | high | 2026-11-17 |
| [华夏ERP /account/list 的 search JSON 进入 MyBatis LIKE '%${name}%' 时间盲注](web-generic-sqli-xiahuia-erp-account-search-json-like-injection.md) | verified | high | 2026-11-05 |
| [单引号被转义的 GBK 注入点用 %bf%27 宽字节逃逸并 UNION 取数](web-generic-sqli-gbk-wide-byte-ctf-ezsql.md) | verified | high | 2026-11-06 |
| [单条注入 SQL 内 BENCHMARK 循环 + 用户变量 @snoop 累积：一次请求轮询 PROCESSLIST 覆盖他人 SQL 的瞬态窗口](web-generic-sqli-mysql-benchmark-single-statement-processlist-poll-loop.md) | verified | high | 2026-12-25 |
| [参数经 intval 写入 Cookie 再从 Cookie 读回拼接：手工伪造 Cookie 跳过入口过滤的前台 SQL 注入](web-generic-sqli-cookie-param-store-forged-cookie-intval-bypass.md) | verified | high | 2026-12-20 |
| [只读 SQL 网关的 AST 校验与执行文本不一致：parseSync 只看到 1 条 SelectStmt，client.query(deparseSync(ast)) 却执行 SELECT; DROP（18.5.10 仍可打穿，+guard 重解析可拦）](web-generic-sqli-readonly-gateway-ast-whitelist-deparse-reparse-bypass.md) | verified | high | 2026-12-25 |
| [可控数据库名先拼 JDBC URL 再拼 SQL：用 # 片段截断让连接合法化后 union 注入](web-generic-sqli-jdbc-url-dbname-hash-truncation.md) | verified | medium | 2026-12-13 |
| [同一 part 写两条 Content-Disposition（第一条带 filename）：Go ParseMultipartForm 归为文件不检查、Django 当表单字段收下 SQLi](web-generic-sqli-duplicate-content-disposition-multipart-parser-differential.md) | verified | medium | 2026-12-10 |
| [后台 MySQL DBA 注入写 Shell：Tomcat 报错泄露绝对路径后 sqlmap --os-shell 上传 JSP](web-generic-sqli-error-path-disclosure-sqlmap-os-shell-jsp.md) | verified | high | 2026-11-18 |
| [后台 SQL 片段 sqls 参数：htmlspecialchars 后再 addslashes 等于没转义，decode 还原引号注入 WHERE](web-generic-sqli-htmlspecialchars-addslashes-decode-where-injection.md) | verified | medium | 2026-11-17 |
| [后台报表/菜单 SQL 编辑器可执行任意 SQL：SQL Server xp_cmdshell 命令执行](web-generic-sqli-admin-report-sql-editor-xp-cmdshell.md) | verified | high | 2026-11-05 |
| [后台留言详情 id 参数直接拼接数字型 UNION 注入：order by 猜列数后回显位读库](web-generic-sqli-book-id-numeric-union-echo.md) | verified | high | 2026-12-13 |
| [后台鉴权配置把 Cookie usercookie 按 - 分割取首段当 userid 直接拼 SQL：未登录即可用 if(substr(...,1,1)='a',sleep(3),sleep(0)) 时间盲注逐字符读用户表 email](web-generic-sqli-usercookie-explode-userid-timeblind.md) | verified | high | 2026-12-21 |
| [启航电商ERP 2.0 的 ${params.dataScope} SQL 注入：order by 探列 + 17 列 union 回显](web-generic-sqli-qihangerp-datascope-params-union-injection.md) | verified | medium | 2026-12-10 |
| [固定查询「select 输入 || flag from flag」：利用 || 的 OR 语义与 PIPES_AS_CONCAT 取回 flag](web-generic-sqli-double-pipe-or-concat-flag-extraction.md) | verified | high | 2026-11-14 |
| [基于运行时错误的 SQL 盲注：exp/cot/pow 溢出、floor(rand) GROUP BY、ST_GeomFromText 动态解析与子查询多行报错 作为条件化布尔 oracle](web-generic-sqli-runtime-error-blind-oracle-exp-spatial-floor-subquery.md) | verified | high | 2026-12-16 |
| [堆叠注入 + RENAME/ALTER TABLE 改表名列名：把目标表伪装成固定查询预期表直接回显 flag](web-generic-sqli-stacked-rename-table-column-adapt-fixed-query.md) | verified | high | 2026-11-14 |
| [堆叠注入改 s_filedata 文件路径：借 FileGUID 下载接口任意文件读取（FileDir 长度溢出到 FilePath）](web-generic-sqli-stacked-file-table-arbitrary-file-read.md) | verified | high | 2026-11-08 |
| [堡垒机自研 SSH 认证口令 SQL 注入：口令限长下分段写脚本，经 PostgreSQL COPY FROM PROGRAM 反弹 Shell](web-generic-sqli-bastion-ssh-auth-password-postgres-copy-program-rce.md) | verified | high | 2026-12-11 |
| [大小写敏感关键字检测 + 反斜杠吞引号：大写绕过 strpos/str_ireplace 组合后用 ASCII()>c 盲注读密码](web-generic-sqli-case-sensitive-blacklist-backslash-blind-ascii.md) | verified | medium | 2026-11-08 |
| [学生管理系统后台学生查询 query 参数 JDBC LIKE 拼接注入：sqlmap 时间盲注与 9 列 UNION 验证](web-generic-sqli-student-manage-adminstudenturl-query-like-concat.md) | verified | high | 2026-12-11 |
| [安全狗 4.0 注入：ord(0x1)/ord(0x0) 替代 1=1 布尔条件，@s:= 变量承接 database()/user() 绕过函数名过滤](web-generic-sqli-safedog-ord-boolean-user-variable-function-bypass.md) | verified | high | 2026-12-13 |
| [安全狗 and/or+if 组合过滤绕过：在 and 与 if 之间插入奇数个特殊字符（~~~ / !!! / ---）](web-generic-sqli-safedog-and-or-if-odd-special-char-bypass.md) | verified | medium | 2026-12-13 |
| [安全狗 WAF SQLi 链：like「%23」谓词藏注释 + 内联注释内嵌换行隐藏 information_schema 完成整库读取](web-generic-sqli-safedog-inline-comment-newline-info-schema.md) | verified | high | 2026-11-15 |
| [安全狗 WAF 字面量过滤下的 MySQL 注入绕过：&&/True 布尔、/*!60000…*/ 填充版本注释拆 order by 与 union select、from. 与 hex()/benchmark() 盲注](web-generic-sqli-safedog-version-comment-filler-from-dot-bypass.md) | verified | medium | 2026-12-14 |
| [安全狗下的 MSSQL 注入：用 %1e（0x1E 记录分隔符）替代空格切分 or/=/函数名绕过规则](web-generic-sqli-mssql-safedog-0x1e-separator-bypass.md) | verified | medium | 2026-11-17 |
| [安全狗类 WAF 注释解析差异绕过：注释填充 fuzz 拆 order by/union select + REGEXP 字符类藏 %23 让 WAF 把后续 payload 当注释](web-generic-sqli-safedog-comment-parser-differential-regexp.md) | verified | medium | 2026-11-14 |
| [密码找回 email 参数 UNION 注入：小写关键字被拦、大写 UNION SELECT 绕过并把查询结果回显到发信提示](web-generic-sqli-supercms-forgot-email-union-case-bypass.md) | verified | medium | 2026-11-12 |
| [密码找回用户名布尔盲注：and/select 被过滤时用 && 替代直读同表 password 字段，登录后伪造 Referer 本地来源拿后续数据](web-generic-sqli-forget-password-username-blind-ampersand-referer.md) | verified | high | 2026-12-14 |
| [密码经 MD5 后拼进 SQL：爆破输入让摘要含 '=' 字节闭合引号，借 MySQL 比较左结合 ('a'='b')='c' 得 0='c' 恒真绕过登录](web-generic-sqli-md5-digest-quote-brute-mysql-compare-precedence.md) | verified | medium | 2026-12-19 |
| [小括号被过滤无函数可用时的 UNION 布尔盲注：CASE WHEN 条件 THEN 0 ELSE 2*1e308 END 以 DOUBLE 溢出报错作 false 分支](web-generic-sqli-paren-filter-case-when-double-overflow-boolean-blind.md) | verified | high | 2026-12-19 |
| [小括号被过滤时用笛卡尔积 JOIN 构造无 IF 延时盲注，逐字符枚举库表列](web-generic-sqli-paren-filter-cartesian-union-where-blind.md) | verified | medium | 2026-11-17 |
| [布尔盲注先定闭合：单引号版 payload 无差异不是「没有注入」，而是闭合符实为 ')——用 1'||'1'='1 与 1')||(1='1 对比差分定出真闭合](web-generic-sqli-boolean-blind-parenthesis-closure-discovery.md) | verified | medium | 2026-11-08 |
| [布尔盲注的大小写陷阱：字符比较大小写不敏感，登录校验区分大小写时用 ORD/ASCII 还原](web-generic-sqli-blind-ascii-case-restore-login.md) | verified | high | 2026-11-06 |
| [布尔盲注真值条件使结果集过大导致请求超时：把连接异常当布尔 oracle 的双 try/except 二分脚本（sqlmap 无结果场景）](web-generic-sqli-boolean-blind-true-conditional-timeout-exception-oracle-binary-search.md) | verified | medium | 2026-11-17 |
| [建站 CMS 留言表单 getip() 无条件信任 X-Forwarded-For 拼进 SELECT/INSERT：未认证 XFF 头注入，1' and sleep(5) and '1'='1 实测延时约 9 秒](web-generic-sqli-getip-xff-formblock-insert-timeblind.md) | verified | high | 2026-12-21 |
| [异或（^）+取反（!）构造布尔盲注：or/and/substr/空格/# 被过滤时用 ^'1'='1 无注释收尾、括号代空格、ASCII(MID(...)) 逐字符爆破](web-generic-sqli-xor-not-boolean-blind-paren-space-no-comment.md) | verified | high | 2026-12-15 |
| [引号黑名单 MySQL 注入：反斜杠转义闭合引号 + 十六进制字面量 UNION 写入会话用户名触发 Jinja2 SSTI](web-generic-sqli-backslash-quote-blacklist-hex-union-session-ssti.md) | verified | high | 2026-11-06 |
| [弱口令扫描/数据库探测功能 target_ip:target_port 可控：自建恶意 MySQL 服务端下发 LOAD DATA LOCAL INFILE 反读 Web 服务器文件，读 ~/.mysql_history（HiStOrY_V2_ 历史）与 .bash_history/my.cnf/flag.ibd 取 flag](web-generic-sqli-weak-scan-target-host-rogue-mysql-history-ibd-read.md) | verified | medium | 2026-12-16 |
| [执法视音频综合管理平台前台 SQL 注入：RelMediaController 直接继承 Yii CController 绕过自定义鉴权基类，id 参数拼接 CDbCommand 报错注入](web-generic-sqli-yii-relmedia-findbyid-controller-inheritance-unauth-error-injection.md) | verified | high | 2026-12-13 |
| [报表 fieldConditions.value 拼接 SQL：updatexml 报错 + union 四列注出 user()/version()](web-generic-sqli-json-fieldconditions-value-updatexml-union.md) | verified | high | 2026-11-07 |
| [报错回显注入点 id 单引号拼接 INTO OUTFILE 直接写 Webshell](web-generic-sqli-error-based-into-outfile-phpstudy-webshell.md) | verified | medium | 2026-11-14 |
| [报错注入 + LOAD_FILE 读服务器文件：updatexml/extractvalue 拼 0x7e 把文件内容带进 XPATH 报错，hex 编码分段规避报错长度与编码问题](web-generic-sqli-error-based-load-file-read-hex-chunked.md) | verified | high | 2026-12-21 |
| [拦截器白名单里的 RunSQL 接口：datasource/db/sqlinfo 全可控，未登录按分号拆分逐条执行任意 SQL](web-generic-sqli-whitelisted-runsql-endpoint-unauth-arbitrary-sql.md) | verified | high | 2026-12-10 |
| [按空格分词的命令式接口 SQL 注入：payload 空格换 /**/、登录回显做布尔盲注，配合前端泄露 TOTP 与本地 flask 代理跑 sqlmap](web-generic-sqli-space-delimited-command-parser-comment-space-totp.md) | verified | high | 2026-12-15 |
| [搜索接口 LIKE '%value%' 字符串拼接导致 SQL 注入](web-generic-sqli-like-clause-append-search.md) | verified | high | 2026-11-05 |
| [搜索框 LIKE '%输入%' 的注入要“闭合再补回”：payload 末尾必须自己补上 %' 把模式串接回去，否则语法错、sqlmap 也跑不出来](web-generic-sqli-like-pattern-closed-then-reopened-quote-payload.md) | verified | high | 2026-11-08 |
| [支付回调 payapi_return2.php 的 SerialNo 只 trim 未走框架 SQL 过滤就拼进 ordernum 单引号查询：VerifyString 签名校验在查询之后不挡注入，按「订单未找到/订单金额不符」两种回显布尔盲注读出管理员 MD5 口令](web-generic-sqli-payment-callback-serialno-trim-concat-boolean-blind.md) | verified | high | 2026-12-20 |
| [教学平台问卷接口 role/id/QuesId 直接 string.Concat 拼进 SQL：报错页回显表名列名，role=1'or'1'='1 一次拉取全部用户列表](web-generic-sqli-dotnet-questionnaire-role-id-concat.md) | verified | high | 2026-11-13 |
| [数字型 IN() 注入遇逗号过滤与单引号转义：CASE WHEN exp(710) 错误 oracle + substr FROM FOR + ascii() 免引号注出库名](web-generic-sqli-in-numeric-exp710-from-for-ascii-bypass.md) | verified | high | 2026-12-11 |
| [数字型上下文绕过 mysql_real_escape_string：id=1 or 1=1](web-generic-sqli-mysql-escape-function-numeric-context-bypass.md) | verified | high | 2026-11-14 |
| [数字型拼接注入 order_sn 闭合括号后 UNION SELECT 写入 INTO DUMPFILE 落 WebShell](web-generic-sqli-numeric-order-sn-union-into-dumpfile.md) | verified | high | 2026-11-18 |
| [数字字面量被过滤时用 pi()/version() 的算术组合构造小整数：floor(pi()) 代 3、ceil(version()) 代 6，0/1 用 !pi() 与 !(!pi())](web-generic-sqli-mysql-numeric-pi-version-expression-bypass.md) | verified | medium | 2026-12-14 |
| [数据库连接地址可控：rogue MySQL 服务端读目标源码拿密码，再连真实库 UDF 提权执行命令](web-generic-sqli-db-endpoint-controllable-rogue-mysql-source-read-udf.md) | verified | high | 2026-11-12 |
| [数据源配置查询注入：SourceCode 直拼 selectOne 由 ROOT 数据源执行，绕过前台普通用户权限读取后台密码](web-generic-sqli-datasource-sourcecode-root-privilege.md) | verified | high | 2026-11-08 |
| [文章提交 INSERT 注入：PHP htmlspecialchars 默认不转义单引号，content 单引号闭合 VALUES 元组追加 `('a',(database()),'a')` 行，子查询结果落库后在前台列表回读](web-generic-sqli-insert-htmlspecialchars-single-quote-tuple-values-readback.md) | verified | high | 2026-12-16 |
| [新翔OA 多文件缺失 checklogin.php：yinzhang/juese/getlist 前台参数直拼 LIKE/LIMIT 致未授权 SQL 注入](web-generic-sqli-xinxiang-oa-missing-checklogin-like-injection.md) | verified | high | 2026-11-11 |
| [无回显时的文件外带：SELECT load_file(源文件) INTO OUTFILE(Web 可写目录) 把服务器文件转存到 Web 目录后 HTTP 下载](web-generic-sqli-mysql-load-file-into-outfile-web-dir-exfil.md) | verified | medium | 2026-12-22 |
| [旧版 IIS/ASP 解码特性绕过 SQLi 关键字 WAF：%uXXXX 转 Unicode、多宽字符折叠出同一字母、ASP 忽略关键字中的 %](web-generic-sqli-iis-unicode-percent-decoding-waf-bypass.md) | verified | medium | 2026-12-21 |
| [时间戳防重放接口的 SQL 注入：自定义 sqlmap tamper 用 time.time() 每请求重算毫秒 timestamp 头并写入 appId/appKey 等业务头](web-generic-sqli-sqlmap-tamper-dynamic-timestamp-header.md) | verified | low | 2026-12-20 |
| [时间盲注单包多上下文探测：11^sleep(5)# 异或拼接同时覆盖无引号/单引号/双引号（及括号）语境](web-generic-sqli-multi-context-xor-sleep-time-probe.md) | verified | high | 2026-12-14 |
| [本地软件类 WAF 规则白盒提取：HOOK 文件写入截获解密后的规则、反编译未混淆规则模块，再按正则固定空白假设定向绕过 SQL 注入](web-generic-sqli-software-waf-rule-extraction-api-hook-regex-audit.md) | verified | high | 2026-12-13 |
| [极致CMS 用户端 release/userinfo 字段过滤 fail-open：get_fields_data 查不到字段即原样返回 POST 数组，Model::update 全字段拼接致 id/molds/tid 与 province/city/address 注入](web-generic-sqli-jizhicms-user-update-fail-open-raw-post.md) | verified | high | 2026-11-22 |
| [极致CMS 留言 INSERT 注入：GetIP() 盲信 CDN-SRC-IP 头，ip 值未经转义拼进 jz_message INSERT，extractvalue 报错注入](web-generic-sqli-jizhicms-message-getip-cdn-src-ip-insert.md) | verified | high | 2026-11-22 |
| [极致CMS 留言评论 INSERT 注入：add() 只按表字段白名单保留键名，frparam() 无参返回原始数据使 id 未转义进 SQL](web-generic-sqli-jizhicms-comment-add-id-field-insert.md) | verified | high | 2026-11-16 |
| [极致CMS 路由回退 + jizhi URL 路径拼接 SQL 注入：任意首段仍落到 HomeController](web-generic-sqli-jizhicms-jizhi-route-fallback-url-path.md) | verified | high | 2026-11-17 |
| [极致CMS/FrPHP 路由把原始请求数组直传控制器方法：murl/html_classtype 等方法的 ID 未过滤进 SQL](web-generic-sqli-jizhicms-frphp-route-raw-param-murl.md) | verified | medium | 2026-11-16 |
| [某 ASP 商业 CMS Search.Asp 的 sokey 搜索型 SQL 注入：request.form 取值直拼 LIKE '%...%'，页面搜索框手工可验布尔真假、GET 扫描无数据，需 POST 才跑得出 ScmsAdmin 管理员哈希](web-generic-sqli-asp-cms-search-sokey-post-like-injection.md) | verified | high | 2026-12-21 |
| [某 CMS 二次注入：add_action 先借 iconv(utf-8→gbk) 的 0x5C 吃掉 FormatValues 单引号改写 UPDATE SET 子句，0<x>x 绕 0x→Ox 以十六进制把 payload 存入 pic，二次请求 pic 留空回填库值触发 UPDATE 注入回显 version()/user()](web-generic-sqli-cms-oncejob-second-order-pic-iconv-quote-eat-update.md) | verified | high | 2026-12-21 |
| [某 CMS 会员接口 checktitle 的 module 参数拼表名 SQL 注入（CVE-2018-6893）：Query Builder 的 from 仍保留逗号与括号，逗号拆表后 FROM 子查询 load_file UNC 路径 DNS 外带](web-generic-sqli-cms-checktitle-module-table-from-subquery-dnslog-cve-2018-6893.md) | verified | high | 2026-12-21 |
| [某 PHP 工单系统两处未授权 UserName 拼接 SQL 注入：repair_show_print.php 时间盲注与 ajax/loaduser.php 报错回显](web-generic-sqli-php-unauth-username-concat-repair-print-loaduser.md) | verified | high | 2026-12-11 |
| [某 WordPress 统计插件短代码 provider 属性直拼 SQL：编辑权限在文章里加入统计短代码，provider 原样拼进 engine 条件（源码中 esc_sql 被注释），UNION 列对齐 + sleep 时间盲注](web-generic-sqli-wordpress-stats-plugin-shortcode-provider-sqli.md) | verified | medium | 2026-12-22 |
| [某 WordPress 表单插件 display-frm-data 短代码 order 属性 ORDER BY 盲注（未授权预览触发）：逗号被追加 it.id 干扰，sqlmap --eval 补 -it.id 并配 commalesslimit tamper](web-generic-sqli-wordpress-form-plugin-display-frm-data-order-orderby-blind.md) | verified | medium | 2026-12-22 |
| [某协同办公系统 block-printTradeBlock 的 orderBy 参数堆叠 SQL 注入：limit 段截断后不做校验直接拼接，下划线被过滤时用 0x 预处理语句完成时间盲注](web-generic-sqli-collab-office-printtradeblock-orderby-limit-stacked-hex-blind.md) | verified | high | 2026-12-21 |
| [某和OA RssModulesHttp.aspx interfaceID 未授权 SQL 注入：GetRssInfo 直接把参数拼进 MSSQL 查询](web-generic-sqli-jhsoft-rssmoduleshttp-interfaceid-unauth.md) | verified | high | 2026-11-09 |
| [某商城 CMS v1.7 前台 pay.php id 表名注入：pe_dbhold 转义引号后仍经 order_table 取首个下划线前内容拼进 FROM 反引号，闭合表名接 UNION 回显 user()](web-generic-sqli-shopcms-alipay-pay-order-table-backtick-union.md) | verified | high | 2026-12-17 |
| [某商城 CMS v1.7 前台 pintuan_id SQL 注入：pintuan_check→pe_select 数组 where 值 `'{$v}'` 无转义直拼，空表 WHERE 不求值需改用子查询 sleep](web-generic-sqli-shopcms-cart-pintuan-id-pe-select-where-concat.md) | verified | high | 2026-12-17 |
| [某开源商城系统前台 SQL 注入：找回密码短信接口对 JSON 参数 str_replace 删反斜杠后 json_decode 还原单引号绕过全局 addslashes，no_need_vcode 绕过验证码校验，mobile 拼进用户查询后 updatexml 报错注入](web-generic-sqli-json-decode-stripslash-vcode-bypass-updatexml.md) | verified | high | 2026-12-21 |
| [某文档/Wiki CMS docompare 的 eid 数组顺序绕过：is_numeric 只校验 eid[0]/eid[1]，array_slice 按 POST 提交顺序取前两元素，可控元素经 implode 拼入 WHERE eid IN (...) 注入](web-generic-sqli-cms-docompare-eid-array-order-slice-implode-in-injection.md) | verified | high | 2026-12-21 |
| [某电商 CMS 前台 API 分发：硬编码 access_token 校验放行 + addslashes 下无引号 goods_id 拼接 SQL 注入（updatexml 报错外带）](web-generic-sqli-api-hardcoded-access-token-unquoted-goods-id.md) | verified | high | 2026-12-20 |
| [某项目管理软件 8.2.6 后台 product-updateorder 的 orderBy SQL 注入：DAO::orderBy 把 | 和 _ 替换成空格后分词加反引号拼接，orderBy 含 order 即过检查，polygon 报错或 PDO 多语句堆叠 INTO OUTFILE 导出 file 表定位 xxxx.php\x81 上传马](web-generic-sqli-product-updateorder-orderby-stacked-outfile-file-table-shell-locate.md) | verified | medium | 2026-12-22 |
| [汉王e脸通 MyBatis `${columnKey} ${order}` 排序注入：queryManyPeopleGroupList 与 queryAntiStealthyList 两个后台接口](web-generic-sqli-hanvon-eface-order-columnkey-mybatis.md) | verified | high | 2026-11-07 |
| [泛微 /mobile/plugin/SyncUserInfo.jsp 的 userIdentifiers 直拼 where id in()：闭合括号后 UNION SELECT 把 user() 放进 email 列回显](web-generic-sqli-weaver-mobile-syncuserinfo-useridentifiers.md) | verified | high | 2026-11-20 |
| [泛微 e-cology CNVD-2023-12632 keyword 注入 MSSQL 变体：三次 URL 编码 + ''+子查询拼接读 @@version，堆叠查询限制卡死命令执行](web-generic-sqli-weaver-ecology-cnvd-2023-12632-mssql-triple-encode.md) | verified | medium | 2026-11-14 |
| [泛微 e-cology mobilemode runSQL 后台 SQL 注入：datasource 非本地池绕过 isSafeSql 执行 insert/update/delete](web-generic-sqli-weaver-mobilemode-runsql-datasource-bypass.md) | verified | high | 2026-11-05 |
| [泛微 e-cology 移动端 /mobile/browser/WorkflowCenterTreeData.jsp 的 formids 参数 SQL 注入：Oracle 下括号闭合后注入，树 JSON 回显查询结果](web-generic-sqli-weaver-mobile-browser-workflowcentertree-formids-oracle-union-echo.md) | verified | medium | 2026-12-14 |
| [泛微 e-cology9 WorkPlanService 前台 SQL 注入：deleteWorkPlan 的 workid 直拼 WorkPlan 查询](web-generic-sqli-weaver-ecology-workplanservice-deleteworkplan.md) | verified | high | 2026-11-07 |
| [泛微 e-office 后台数据源 SQL 执行点：injectCheck 边界正则被版本注释绕过，general_log 写 webshell](web-generic-sqli-eoffice-datasource-injectcheck-boundary-regex-versioned-comment-general-log.md) | verified | high | 2026-12-13 |
| [泛微 e-office10 IM 服务 Socket.IO 握手 loginUserId 拼接 SQL：outline recordLength 事件 UNION 回显账号口令](web-generic-sqli-weaver-eoffice10-im-socketio-loginuserid-union.md) | verified | high | 2026-11-13 |
| [泛微 E10 getLogManagerByCon/getAllArthasPort 拼接 searchInput SQL 注入：sleep 时间盲注](web-generic-sqli-weaver-e10-logmanager-arthasport-searchinput.md) | verified | medium | 2026-11-07 |
| [泛微 e9 /api/doc/out/more/list 未授权布尔盲注：两段式 sessionKey 与 counts 判真](web-generic-sqli-weaver-e9-doc-out-more-list-boolean-blind.md) | verified | high | 2026-11-05 |
| [泛微 e9 browser.jsp 未授权 union 注入：%20 制造双斜杠绕过移动端安全规则](web-generic-sqli-weaver-e9-browser-jsp-double-slash-sqli.md) | verified | high | 2026-11-05 |
| [泛微 e9 FileDownloadLocation 未授权 SQL 注入：union 控制 emlpath/subject 实现任意文件读取与密码回显](web-generic-sqli-weaver-e9-filedownloadlocation-union-file-read.md) | verified | high | 2026-11-05 |
| [泛微移动端 workflowCenterTreeData.jsp 的 node 参数 SQL 注入：type_value 按下划线拆分后 value 直拼 workflowtype，用 5/if() 布尔差分盲注](web-generic-sqli-weaver-mobile-workflowcentertree-node.md) | verified | high | 2026-11-20 |
| [注入点在 LIMIT 之后时用 INTO @,@ 测字段数：变量个数与结果列数不符报 1222，逐步加 @ 即可数出列数](web-generic-sqli-mysql-limit-into-vars-column-count.md) | verified | high | 2026-12-14 |
| [注入点尾部被追加引号括号的闭合与 sqlmap 适配：--prefix/--suffix 补闭合，space2plus + --skip-urlencode 保载荷原样](web-generic-sqli-appended-quote-closure-sqlmap-skip-urlencode.md) | verified | high | 2026-11-20 |
| [注册手机号二次注入：phone 字段以 0x 十六进制字面量写入 SQL 片段，登录后相似电话查询的 count(*) 被 UNION 注入，用 ORDER BY 1 DESC 把注入行排到首行回显](web-generic-sqli-register-phone-hex-literal-second-order-union-order-by-desc-first-row.md) | verified | high | 2026-12-20 |
| [注册用户名二次注入答题计分 SQL：if(cond, exp(999999999999), 1) 溢出报错即 grade 0，作为布尔盲注 oracle 逐字符读 flag](web-generic-sqli-register-username-second-order-grade-exp-error-oracle.md) | verified | high | 2026-12-20 |
| [注册用户名数值表达式注入 0'+(select ...)+'0：MySQL 求值后作为用户名回显，hex(hex()) 保纯数字 + substr(... from N for 10) 规避 DOUBLE 科学计数法丢精度](web-generic-sqli-register-username-numeric-expression-double-hex-substr-from-for.md) | verified | medium | 2026-12-20 |
| [源码泄露审计出的 stripSQL 关键字替换黑名单绕过：Cookie 登录参数引号注入 + `$table` 表名拼接注入](web-generic-sqli-stripsql-nbsp-blacklist-cookie-table-injection.md) | verified | medium | 2026-11-20 |
| [灵当 CRM 微信订单列表 crm_user_id 时间盲注：module=WxOrder&action=getOrderList 数字参数直拼 WHERE，且该入口未加载 360safe 全局过滤](web-generic-sqli-lingdang-crm-wxorder-crm-user-id-time-blind.md) | verified | high | 2026-12-10 |
| [熊海CMS editsoft.php 的 id 与安装目录 index.php 的用户名参数直拼 SQL：download 表 18 列联合注入 + extractvalue 报错读库](web-generic-sqli-xhcms-editsoft-install-union-error-injection.md) | verified | medium | 2026-11-15 |
| [瑞友天翼 7.0.5.1 PHP 升级致 magic_quotes 失效：appsave/appdel GET 注入与 INTO OUTFILE 写 WebShell](web-generic-sqli-ruiyou-tianyi-php54-appsave-appdel-outfile-webshell.md) | verified | high | 2026-11-09 |
| [瑞友天翼应用虚拟化 AgentBoard.XGI SQL 注入 INTO OUTFILE：Windows WebRoot 写 PHP webshell RCE](web-generic-sqli-ruiyou-tianyi-agentboard-xgi-union-outfile-webshell.md) | verified | medium | 2026-11-11 |
| [电影 CMS 代理后台 agent/index.php：type=Sell/close 的 id 未过滤直拼 UPDATE d_kami，注册代理后 SQL 注入（sqlmap 时间盲注）](web-generic-sqli-moviecms-agent-index-kami-id-update-timeblind.md) | verified | high | 2026-12-16 |
| [登录 SQL 注入空格与逗号被过滤：括号替代空格 + mid(...from...for...) 免逗号，sleep 条件时间盲注拖库](web-generic-sqli-login-paren-space-mid-from-for-time-blind.md) | verified | high | 2026-12-10 |
| [登录 username 布尔盲注：单次替换黑名单双写绕过（oorr/seselectlect/passwoorrd）+ /**/ 代空格 + ascii(substr(...)) 二分拖出 admin 密码](web-generic-sqli-login-double-write-space-comment-ascii-boolean-blind.md) | verified | high | 2026-12-16 |
| [登录 username 注入点用 `'||IF((SELECT ascii(substr(expr,c,1)))>N,sleep(t),1)#` 做时间盲注：`||` 当 OR，Java 客户端二分 ASCII 逐字符 dump MariaDB（version/database/information_schema/表数据）](web-generic-sqli-if-ascii-substr-sleep-time-blind-java-binary-search.md) | verified | high | 2026-12-16 |
| [登录处 clean() 用 htmlentities(ENT_QUOTES) 只转引号不转反斜杠：username 结尾单个反斜杠吞掉闭合引号让 password 变成 union 注入点；$_REQUEST 按 GPCS 被 POST 同名参数覆盖，绕过作用在 $_REQUEST 上的 SQL 关键字正则黑名单](web-generic-sqli-htmlentities-ent-quotes-backslash-swallow-request-post-shadow.md) | verified | high | 2026-12-20 |
| [登录处 UNION 注入伪造管理员行：密码列填已知明文 MD5 使哈希比对通过](web-generic-sqli-login-union-forge-admin-known-md5.md) | verified | high | 2026-11-08 |
| [登录失败日志 INSERT 未转义：主查询转义之外的第二注入面，DB 错误经 getErrorMsg 日志函数回显](web-generic-sqli-login-failure-log-insert-error-readback.md) | verified | medium | 2026-12-14 |
| [登录密码 UNION 布尔盲注：'))) union select 1# 以登录成败为 oracle，if(SUBSTR(expr,pos,1) > 'c',1,NULL) 字符序二分提取](web-generic-sqli-login-union-if-substr-lexicographic-blind.md) | verified | high | 2026-12-20 |
| [登录密码字段未加引号：利用 or 优先级构造恒真条件绕过登录](web-generic-sqli-login-password-unquoted-or-bypass.md) | verified | high | 2026-11-05 |
| [登录校验把密码交给 SQL LIKE 模式匹配：password=% 通配符直通后台](web-generic-sqli-like-wildcard-login-password-bypass.md) | verified | medium | 2026-12-13 |
| [登录框 WAF 黑名单（sleep|benchmark|=|like|regexp|and|substr|union|空白|逗号|ascii|>）绕过：/**/ 代空格、&& 代 and、mid(... from N for 1) in ('c') 免逗号免等号，按响应长度 75 布尔盲注出目标用户密码](web-generic-sqli-login-waf-blacklist-comment-ampersand-mid-from-for-in-length-blind.md) | verified | high | 2026-12-20 |
| [登录框注入点只过滤单引号/select/union/空格/逗号：用反斜杠吞掉闭合引号 + %09 替代空格 + substr(...from N for M) 绕过逗号过滤，ASCII 盲注出同表 code 字段登录](web-generic-sqli-login-quote-escape-tab-substr-from-for-ascii-blind.md) | verified | high | 2026-11-09 |
| [登录用户名注入 + 注释符万能密码：枚举管理员用户名接管后台](web-generic-sqli-login-username-comment-universal-password.md) | verified | high | 2026-11-05 |
| [盲注配额受限 + 无放回随机排列：已中字符从有序候选集删除并二分，把 36 位提取压进 140 次访问上限（Σlog2(k)≈138）](web-generic-sqli-blind-bisect-shrinking-charset-permutation-request-quota.md) | verified | high | 2026-12-22 |
| [禁数字与截取函数的布尔盲注：true and (子查询) like 'prefix%' 逐字符提取](web-generic-sqli-true-and-like-prefix-blind-no-digits.md) | verified | high | 2026-11-06 |
| [禅道 11.6 api getModel 动态调用 api::sql：PATH_INFO 直接下发 SELECT 读取 zt_user 口令](web-generic-sqli-zentao-api-getmodel-sql-select.md) | verified | medium | 2026-11-21 |
| [禅道 8.2-9.2.1 block orderBy 的 limit 段未过滤 SQL 注入：堆叠语句 INTO OUTFILE 写 webshell](web-generic-sqli-zentao-block-orderby-limit-into-outfile-webshell.md) | verified | high | 2026-11-18 |
| [禅道 baseRouter::setVersion 未过滤 account 直接拼 SQL：index.php 初始化阶段即可未授权注入](web-generic-sqli-zentao-router-setversion-account-preath.md) | verified | high | 2026-11-09 |
| [禅道开源版 my-preference 配置项二次 SQL 注入：zt_config 的 value 覆盖 config->vision，router::setControlFile 直接拼接导致堆叠插入用户](web-generic-sqli-zentao-preference-config-second-order-stacked-insert.md) | verified | high | 2026-12-12 |
| [禅道开源版搜索 words 参数：getSqlParams 直接拼进 AGAINST() 与 LIKE 双条件导致前台 SQL 注入](web-generic-sqli-zentao-search-words-against-like.md) | verified | high | 2026-11-08 |
| [科迈 RAS 4.0 Server/*.php 多处 SQL 注入：GET 参数经 COM 组件直拼 SQL，INTO OUTFILE 写 webshell 到 Apache 目录](web-generic-sqli-comexe-ras-server-php-outfile-webshell.md) | verified | high | 2026-11-17 |
| [移动端前台接口布尔盲注：登录响应差异枚举有效用户名，username 参数闭合单引号后 AND 1=1/1=2 以 JSON 字段有无为 oracle](web-generic-sqli-frontend-api-username-enum-boolean-json-oracle.md) | verified | medium | 2026-12-14 |
| [笛卡尔积时间盲注：SLEEP、空格与等号被过滤时逐字符提取](web-generic-sqli-cartesian-product-time-blind.md) | verified | high | 2026-11-05 |
| [等号被过滤时用 XOR（^）当比较运算符：if(... ^ ... , BENCHMARK) 造时间盲注 oracle](web-generic-sqli-xor-boolean-oracle-no-equal-sign.md) | verified | medium | 2026-11-09 |
| [统一过滤函数是 opt-in：业务代码直接读 $GLOBALS/$_GET 拼接 SQL 绕过 input() 消毒，报错注入回显](web-generic-sqli-opt-in-sanitizer-bypass-globals-concat.md) | verified | high | 2026-12-14 |
| [联合注入读 information_schema.columns.column_comment：提取藏在列注释中的隐藏数据](web-generic-sqli-information-schema-column-comment-hidden-data.md) | verified | high | 2026-12-13 |
| [自写框架 query() 未过滤 + 控制器 gid 直拼数字型 SQL：正则 WAF 用空注释 /**/ 作分隔、and(updatexml(...)) 避开比较符正则，报错回显数据库用户](web-generic-sqli-custom-framework-query-unfiltered-empty-comment-updatexml.md) | verified | medium | 2026-12-15 |
| [自定义 insert() 用 preg_replace 把成对反引号换成单引号：值里带反引号打乱配对，a`,0x...)# 逃出引号实现 INSERT 注入（addslashes 无效）](web-generic-sqli-preg-replace-backtick-pairing-insert-injection.md) | verified | high | 2026-12-15 |
| [自连接重名列报错枚举列名：users a JOIN users b 触发 Duplicate column name，用 USING(已知列) 逐个推进](web-generic-sqli-mysql-join-using-duplicate-column-name-leak.md) | verified | high | 2026-12-14 |
| [若依系注册接口关闭仍存活：tenantId 字符串拼接进 sys_config 查询的报错 UNION SQL 注入](web-generic-sqli-ruoyi-register-disabled-tenantid-concat-union.md) | verified | high | 2026-12-11 |
| [苹果CMS 8.0 搜索 wd 字符型注入：addslashes 在前、chkSql 循环 urldecode 在后，%25%35%63 在转义之后还原反斜杠并配合未过滤的 ||/if/regexp/sleep 时间盲注](web-generic-sqli-applecms-wd-double-encode-chksql-bypass.md) | verified | medium | 2026-12-13 |
| [语义型 WAF 的 SQLi 绕过：OR/|| 解析差异与闭合-运算符-函数逐层 fuzz](web-generic-sqli-semantic-waf-layerwise-bypass.md) | verified | high | 2026-11-05 |
| [调试接口直通 mysqli_real_connect：连接参数与 SQL 语句全可控导致任意 SQL 执行与 load_file 文件读取](web-generic-sqli-mysqli-user-controlled-connect-loadfile.md) | verified | high | 2026-11-18 |
| [跨参数注释包裹绕 WAF：a=/*&payload&b=*/ 让注释剥离器吞掉恶意参数、后端按参数边界解析](web-generic-sqli-waf-comment-cross-parameter-wrap-bypass.md) | verified | medium | 2026-11-21 |
| [路径参数 userId 数字型 SQL 注入：1001-1 算术表达式仍返回 1000 号记录](web-generic-sqli-path-userid-arithmetic-expression.md) | verified | high | 2026-11-14 |
| [达梦 DMSQL 注入实战：无 updatexml 时用除零/exp 溢出报错与布尔盲注，靠 SYS 系统表与 UTL_* 带外取数](web-generic-sqli-dameng-dmsql-error-boolean-oob-systables.md) | verified | medium | 2026-11-08 |
| [过滤函数 stophack 用 str_ireplace 把命中词换成占位串且 header 跳转后不 exit：执行继续、查询照拼，数字型 id 处避开列表字符用 if/ascii/mid + benchmark 时间盲注逐字符读 flag](web-generic-sqli-str-ireplace-blacklist-no-exit-benchmark-time-blind.md) | verified | high | 2026-12-20 |
| [逆序 Base64 参数 SQL 注入（==QM 即 1）：还原编码后靠关键字双写、/**/ 代空格、like 代等号与 extractvalue 报错闭式拖库](web-generic-sqli-reversed-base64-param-double-write-extractvalue.md) | verified | medium | 2026-12-17 |
| [逗号/空格/or/^ 被过滤时的 REGEXP 后缀盲注：$ 锚点倒序猜字符、GROUP_CONCAT(x SEPARATOR '@') 免逗号、or 被删用 separatoorr 双写与大写 Or](web-generic-sqli-regexp-suffix-blind-comma-or-space-filter-bypass.md) | verified | high | 2026-12-15 |
| [逗号被 explode 分隔禁止时的 INSERT 注入：CASE WHEN + LIKE 前缀比较 + sleep 时间盲注，cast(... as char) 嵌回字符串（免 IF/substring）](web-generic-sqli-comma-forbidden-explode-case-when-like-cast-char-time-blind.md) | verified | high | 2026-12-16 |
| [通天星 CMSV6 edu_security_officer/disable 的 ids 直拼 UPDATE ... IN：大写 SLEEP 与 %28 编码绕过 SQL 过滤器的时间盲注](web-generic-sqli-cmsv6-edu-security-officer-disable-ids.md) | verified | high | 2026-11-08 |
| [通天星 CMSV6 point_manage/merge 的 name 直拼 WHERE：大写/换行绕过 XssSqlFilter 后 UNION INTO DUMPFILE 写 JSP WebShell](web-generic-sqli-cmsv6-point-manage-merge-name-dumpfile.md) | verified | medium | 2026-11-08 |
| [通达OA 2013 /interface/ugo.php OA_USER 双重 URL 编码报错注入：urldecode 后拼入 USER 查询，绕 union/into 过滤](web-generic-sqli-tongda-oa-2013-ugo-oa-user-double-urlencode-error-injection.md) | verified | high | 2026-11-16 |
| [通达OA 2013 recycle/show.php entity_name 宽字节注入：PHP 字符串插值执行 fputs 直接写出 WebShell](web-generic-sqli-tongda-oa-2013-entity-name-gbk-injection-php-write.md) | verified | medium | 2026-11-16 |
| [通达OA 2015 /ispirit/retrieve_pwd.php 用户名盲注：if()+power() 绕过 sql_injection 黑名单做布尔/报错判库](web-generic-sqli-tongda-oa-2015-retrieve-pwd-username-if-power-blind.md) | verified | high | 2026-11-16 |
| [通达OA 2017 keywords 注入：_SERVER[QUERY_STRING] 直落 WHERE，@反引号变量扰乱 sql_injection 引号配对实现 exp 盲注绕过](web-generic-sqli-tongda-oa-2017-keywords-querystring-quote-pairing-bypass.md) | verified | high | 2026-11-16 |
| [金和 OA C6 /servlet/clobfield 的 readClob 分支四参数拼接 SQL：sKeyvalue 报错注入泄露 MSSQL 版本](web-generic-sqli-jhsoft-clobfield-readclob-concat.md) | verified | high | 2026-11-11 |
| [金和 OA C6 /servlet/imagefield 的 readimage 分支四参数拼接 SQL：sKeyvalue 闭合单引号后 WAITFOR DELAY 时间盲注](web-generic-sqli-jhsoft-imagefield-readimage-concat.md) | verified | high | 2026-12-13 |
| [金和 OA C6 GeneralXmlhttpPage.aspx CheckAppraiseState 的 id 直拼 SQL：MSSQL WAITFOR 时间盲注](web-generic-sqli-jhsoft-generalxmlhttppage-appraiseid-time-sqli.md) | verified | high | 2026-11-07 |
| [金和 OA C6 JHSoft.WCF/TEST/GetAttOut 请求体去引号后拼入 keyid 查询：UNION 注入回显 MSSQL 版本](web-generic-sqli-jhsoft-getattout-keyid-union.md) | verified | high | 2026-11-11 |
| [金和 OA C6 MailTemplates.aspx 的 tempID 直拼 MailTemplates 表查询：未授权 GET 触发 MSSQL WAITFOR 时间盲注](web-generic-sqli-jhsoft-mailtemplates-tempid-time-blind.md) | verified | high | 2026-12-13 |
| [金和OA SignUpload.ashx 未授权 SQL 注入：token 下划线分割第一段直接拼入 getDocInfo 的 AskID 条件，MSSQL WAITFOR DELAY 时间盲注](web-generic-sqli-jhsoft-signupload-ashx-token-split-concat-mssql-time-blind.md) | verified | high | 2026-12-13 |
| [金微手机商城 Jms V0.3.8 admin.php：JSON 请求体 act/uid 直拼 ID 查询，Rpl 过滤空格与引号后用 || 与十六进制做时间盲注](web-generic-sqli-jms-admin-json-uid-rpl-filter-time-blind.md) | verified | high | 2026-11-17 |
| [隐藏参数发现到 SQL 注入：Arjun 扫出 PHP 端点 ?id + Burp Intruder 枚举报错差分 + if(sleep) 时间盲注](web-generic-sqli-arjun-hidden-param-intruder-diff-time-blind.md) | verified | high | 2026-11-08 |
| [静态资源/图片接口的 URL 文件名 SQL 注入：%df' 宽字节闭合，%23 注释固定扩展名后 UNION 取数](web-generic-sqli-image-path-filename-wide-byte-injection.md) | verified | high | 2026-11-14 |
| [非 HTTP 原始 TCP 登录服务的 SQL 时间盲注：TCP→HTTP 中转代理让 sqlmap 可用](web-generic-sqli-raw-tcp-login-relay-proxy.md) | verified | high | 2026-11-05 |
| [面向查询编程（QoP）：纯 SQL 实现内存泄漏/64位指针解包/指针算术/打包（hex_map）/伪造 tokenizer 对象/堆喷（replace+zeroblob）/FTS3 MATCH 堆泄漏](web-generic-sqli-sqlite-qop-query-oriented-programming-primitives.md) | verified | medium | 2026-12-15 |
| [骑士CMS人才系统 SE 版前台 SQL 注入：jobfairol/resumelist 的 keyword 双重 URL 解码后进入 MATCH AGAINST 布尔模式，union sleep 时间盲注与 updatexml 报错回显](web-generic-sqli-qishicms-jobfairol-resumelist-keyword-double-urldecode.md) | verified | high | 2026-11-16 |
| [黑名单 WAF 挡 information_schema 时的 MySQL 布尔盲注：if(条件, 合法 server code, 0) 响应长度 oracle + @@ 系统变量取数](web-generic-sqli-boolean-blind-valid-server-code-response-length-oracle.md) | verified | high | 2026-12-18 |
| [齐博CMS do/activate.php 激活序列 SQL 注入：mymd5 解密出的 username 未过滤拼入 get_passport 的 username='$value'，updatexml 报错读超管用户名与 MD5 密码](web-generic-sqli-qibo-cms-activate-md5-id-mymd5-username-updatexml.md) | verified | high | 2026-12-20 |
| [齐博CMS v7 后台 SQL 注入：admin/html.php make_SPhtml 的 idDB[]/fiddb[] 经 implode 直拼 IN() 条件，updatexml 报错回显](web-generic-sqli-qibo-cms-admin-html-sphtml-iddb-implode-in-updatexml.md) | verified | high | 2026-12-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
