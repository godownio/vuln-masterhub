# 通用模板注入

## 这层是什么

模板引擎识别、探测与利用。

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
| [Beetl getTemplate 模板串由业务参数拼接：rule 表达式经 print() 进入模板引擎 RCE](web-generic-ssti-beetl-gettemplate-user-rule-print-rce.md) | verified | high | 2026-11-11 |
| [Beetl 模板 ${@类.方法} 静态调用：java.lang Runtime/Process 被禁后改用 Class.forName 反射串出命令执行](web-generic-ssti-beetl-static-class-reflect-runtime-blacklist-bypass.md) | verified | high | 2026-11-08 |
| [Beetl 自定义白名单 NativeSecurityManager 被模板 public static test() 重写 callPattern 绕过，再 Beans.instantiate+SpEL RCE](web-generic-ssti-beetl-custom-whitelist-static-test-mutation.md) | verified | medium | 2026-11-09 |
| [Bolt CMS 后台主题模板编辑改 index.twig + 清除缓存触发 Twig filter('system') 命令执行](web-generic-ssti-boltcms-admin-template-edit-twig-filter-system-rce.md) | verified | high | 2026-11-12 |
| [BootDo 工作流待办消息存储后经 VelocityUtils.RenderData 求值：二阶 Velocity 模板注入 RCE](web-generic-ssti-bootdo-velocity-todomessage.md) | verified | high | 2026-11-05 |
| [CicadasCMS（CVE-2025-1556）后台模板编辑 Beetl 注入：@Class 静态调用 ScriptEngineManager 经 Nashorn eval 执行命令](web-generic-ssti-cicadascms-cve-2025-1556-template-edit-beetl-scriptengine-nashorn.md) | verified | high | 2026-12-11 |
| [Craft CMS SEOmatic ≤3.1.3 canonicalUrl 默认 Twig 模板 SSTI（CVE-2018-14716）：无匹配条目的 URL 路径中的 Twig 被求值并回显在 Link canonical 头，Twig 2 _self 失效后用 craft.config.get + User-Agent|slice 拆参读 config/db.php](web-generic-ssti-craft-cms-seomatic-canonicalurl-twig-path-craft-config-get-read.md) | verified | high | 2026-12-20 |
| [Cscms 模板引擎 {cscmsphp} 标签 eval：template_parse 正则捕获标签内容后 eval("return ...")，gbook 留言经数据库拼回模板触发存储型 SSTI](web-generic-ssti-cscms-cscmsphp-template-tag-eval-gbook-stored-injection.md) | verified | high | 2026-12-15 |
| [CVE-2021-29454 Smarty math 标签 eval 注入：八进制转义绕过正则，("\163\171\163\164\145\155")(...) 以字符串函数名调用 system](web-generic-ssti-smarty-cve-2021-29454-math-equation-octal-eval.md) | verified | high | 2026-11-15 |
| [FastCMS 0.1.5 后台模板编辑 FreeMarker 注入：?new Execute 直接命令执行](web-generic-ssti-fastcms-template-edit-freemarker-rce.md) | verified | high | 2026-11-05 |
| [FreeMarker ?api 开启后的任意文件读取：Class.getResourceAsStream 与 URI.create→openConnection 两条链](web-generic-ssti-freemarker-api-builtin-arbitrary-file-read.md) | verified | medium | 2026-12-13 |
| [FreeMarker SAFER_RESOLVER 绕过：第三方 TemplateModel、静态块、ProtectionDomain 与 ?api](web-generic-ssti-freemarker-safer-resolver-bypass.md) | verified | high | 2026-11-05 |
| [FreeMarker SSTI 下用 object.class.getResourceAsStream 逐字节读取 classpath 配置](web-generic-ssti-freemarker-classpath-resource-read.md) | verified | high | 2026-11-05 |
| [FreeMarker 模板加载目录指向业务可写路径：审计 setTemplateLoaderPaths/foregroundView 定位写 .html 的功能点，写模板即 SSTI](web-generic-ssti-freemarker-writable-template-loader-path-audit.md) | verified | high | 2026-12-10 |
| [FuelCMS Dwoo 安全策略空实现：Closure::fromCallable 链式调用绕过沙箱执行命令](web-generic-ssti-dwoo-security-policy-empty-rce.md) | verified | high | 2026-11-05 |
| [Java CMS 页面 Markdown 内容二次渲染 SSTI：${exec('ls /')} 保存后直接执行命令](web-generic-ssti-java-cms-markdown-page-exec.md) | verified | medium | 2026-11-07 |
| [JFinalCMS 后台模板编辑 Enjoy SSTI：java.beans.Beans::instantiate 取 ScriptEngineManager 执行系统命令](web-generic-ssti-jfinalcms-enjoy-beans-instantiate-scriptengine-rce.md) | verified | medium | 2026-11-11 |
| [Jinja2 SSTI 黑名单绕过：{%print()} 配 %c 数字码点构造 __globals__/__builtins__/eval 调用链](web-generic-ssti-jinja2-print-percent-c-globals-eval.md) | verified | medium | 2026-12-13 |
| [JPress 评论邮件通知 Enjoy 模板注入：后台模板设置注入 + 前台评论触发，Fastjson ParserConfig 引 ScriptEngineManager 执行命令](web-generic-ssti-jpress-comment-email-enjoy-fastjson-scriptengine-rce.md) | verified | medium | 2026-11-15 |
| [ljcms 后台模板编辑写 Smarty 模板 RCE：allow_php_tag=false 仍可用 {if file_put_contents(...)} 落 shell](web-generic-ssti-ljcms-admin-template-smarty-file-put-contents.md) | verified | high | 2026-11-17 |
| [MacCMS v8 搜索 wd：超长 union(...) 触发 PCRE 回溯上限让 360 WAF 正则失配，{if-...} 标签进入 ifex eval 写马](web-generic-ssti-maccms-wd-backtrack-waf-ifex-eval.md) | verified | medium | 2026-12-14 |
| [MCMS 5.2.4 后台模板编辑路径穿越写 FreeMarker 模板：?new Execute 注入后台首页触发 RCE](web-generic-ssti-mcms-template-save-freemarker-execute.md) | verified | medium | 2026-11-07 |
| [MCMS 5.3.1 writeFileContent 模板文件写入：`::$DATA` 绕过 ftl 后缀黑名单写 form.ftl，访问 /ms/cms/content/form 触发 FreeMarker RCE](web-generic-ssti-mcms-5-3-1-writefilecontent-ads-ftl-rce.md) | verified | high | 2026-11-13 |
| [MCMS 后台模板编辑结合静态化/自定义页面渲染触发 FreeMarker SSTI RCE](web-generic-ssti-mcms-template-edit-freemarker-rce.md) | verified | high | 2026-11-08 |
| [MRCMS 后台文件管理改模板 + 栏目绑定模板渲染：FreeMarker ObjectConstructor 模板注入 RCE](web-generic-ssti-mrcms-template-edit-freemarker-column-render.md) | verified | high | 2026-12-13 |
| [OTCMS 后台模板管理直接写入 Smarty 模板触发 SSTI：{otcms:} 前缀表达式求值，template_object 载荷执行 system 命令](web-generic-ssti-otcms-admin-template-smarty-rce.md) | verified | high | 2026-11-12 |
| [Rails render template: 拼接 params 可遍历 app/views 任意模板：把 .erb 写进 views 后按动态模板名渲染即 ERB RCE](web-generic-ssti-rails-render-template-param-traversal-erb-rce.md) | verified | high | 2026-12-20 |
| [Ruby ERB 模板注入：%x{} 直接执行系统命令读 flag](web-generic-ssti-ruby-erb-percent-x-command-exec.md) | verified | high | 2026-11-06 |
| [Ruby ERB 注入被截断到 7 字符时用 <%=$~%> 回显全局 $~ 的正则匹配结果作 oracle，逐字符爆破 ENV['SECRET'] 并伪造 HS256 JWT](web-generic-ssti-ruby-erb-dollar-tilde-matchdata-jwt-secret-bruteforce.md) | verified | high | 2026-12-15 |
| [Ruby Mustache 服务端模板注入：无参方法链 + ActiveSupport constantize 调任意类 → ActiveRecord 读/删客户数据](web-generic-ssti-ruby-mustache-method-chain-constantize-activerecord.md) | verified | high | 2026-12-15 |
| [Ruby 参数数组类型混淆绕过 ERB 注入长度限制：params[:name][0,7] 对数组按元素切片而非按字符](web-generic-ssti-ruby-params-array-slice-length-bypass-erb.md) | verified | high | 2026-12-14 |
| [Salesforce Marketing Cloud AMPScript 求值注入：预览接口 message 参数被当 AMPScript 执行，HTTPGet 发起 SSRF、LookupRows 读 Data Extension 批量拖取用户数据](web-generic-ssti-ampscript-preview-message-eval-httpget-lookuprows.md) | verified | high | 2026-12-18 |
| [Sinatra 类污染利用：改写 public_folder 读任意目录、覆盖 templates 哈希注入 ERB 模板拿 RCE](web-generic-ssti-sinatra-class-pollution-public-folder-templates.md) | verified | medium | 2026-11-08 |
| [Smarty 3.1.31 display() 模板名注入（CVE-2017-1000480）：模板名拼进编译文件注释，*/ 闭合后执行任意 PHP](web-generic-ssti-smarty-cve-2017-1000480-display-template-name-comment-injection.md) | verified | medium | 2026-11-14 |
| [Smarty SSTI 沙盒/黑名单绕过：template_object->smarty->disableSecurity 关闭安全策略，{function name=...} 函数名注入 PHP 代码](web-generic-ssti-smarty-disable-security-template-object-function-tag-rce.md) | verified | medium | 2026-11-15 |
| [Smarty SSTI：默认非沙箱直接 RCE 与 Smarty 4/5 严格模式静态方法绕过](web-generic-ssti-smarty-direct-rce-v4-v5-bypass.md) | verified | high | 2026-11-04 |
| [SSTI WAF 关键字拆分绕过：字符串拼接 + __eq__ 取 globals + os.popen 读文件](web-generic-ssti-waf-string-concat-eq-globals-bypass.md) | verified | high | 2026-11-06 |
| [SSTI 报错回显外带：把命令输出作为非法参数由异常消息吐出](web-generic-ssti-error-message-exfiltration.md) | verified | high | 2026-11-05 |
| [SSTI 模板引擎识别：决策树探测与报错特征对照](web-generic-ssti-engine-identification-decision-tree-errors.md) | verified | high | 2026-11-04 |
| [Symfony ExpressionLanguage 公式求值注入：values[v1]=this 取得当前控制器对象，对象转储泄漏容器与 env（FLAG）](web-generic-ssti-symfony-expressionlanguage-this-controller-env-leak.md) | verified | medium | 2026-12-17 |
| [Symfony Twig app 全局变量 RCE：app.request.query.filter 第四参传 FILTER_CALLBACK 与 system 经 filter_var 执行命令](web-generic-ssti-twig-symfony-app-request-filter-callback-rce.md) | verified | high | 2026-12-14 |
| [Symfony Twig file_excerpt 过滤器任意文件读取：SSTI 中 srcContext=-1 经 highlight_file 整文件回显](web-generic-ssti-twig-symfony-file-excerpt-arbitrary-file-read.md) | verified | high | 2026-12-14 |
| [Thymeleaf SSTI WAF 绕过：getClass().forName 反射 + 字符串拼接读取任意文件](web-generic-ssti-thymeleaf-reflection-files-read-waf-bypass.md) | verified | medium | 2026-11-06 |
| [Thymeleaf 模板注入：SpringTemplateEngine.process() 直接把请求参数当模板文本渲染，${...} SpEL 表达式执行任意命令](web-generic-ssti-thymeleaf-process-user-input-template.md) | verified | high | 2026-12-10 |
| [Twig 1.x SSTI _self.env 链：registerUndefinedFilterCallback(exec) + getFilter 经 call_user_func 执行任意 PHP 函数，或 setCache/loadTemplate 远程模板包含](web-generic-ssti-twig-1x-self-env-registerundefinedfiltercallback-rce.md) | verified | medium | 2026-11-14 |
| [Twig SSTI 回调函数名黑名单绕过：striptags/title 过滤器现场拼出 Passthru，再作为 map 回调执行命令](web-generic-ssti-twig-filter-built-callback-name-blacklist-bypass.md) | verified | medium | 2026-12-13 |
| [Twig SSTI：filter/map/reduce/sort 过滤器回调 system 实现命令执行与写文件](web-generic-ssti-twig-filter-map-reduce-callback-rce.md) | verified | medium | 2026-11-04 |
| [Velocity.evaluate 字符串模板注入：用户输入拼入模板即反射 Runtime.exec；template.merge 仅在模板源码可控时成立](web-generic-ssti-velocity-evaluate-string-template-rce.md) | verified | high | 2026-11-07 |
| [X-Forwarded-For 拼入 Smarty display("string:") 的头模板注入 RCE（配合 php://filter 源码泄露定位 sink）](web-generic-ssti-smarty-xff-display-string-header-injection.md) | verified | high | 2026-12-10 |
| [无回显 SSTI 的输出通道：把命令结果追加进「被源码路由回显」的文件，再由页面读回](web-generic-ssti-no-echo-append-source-route-readback.md) | draft | medium | 2026-11-08 |
| [模板引擎定界符变体与条件盲注：禁用 $ 后 ~ 仍可解析（读解析器源码找等价字符），if+正则做逐字符 oracle](web-generic-ssti-template-delimiter-equivalent-conditional-blind.md) | verified | medium | 2026-11-11 |
| [游戏通关接口 SQL 注入的 union 回显列被 Jinja 模板二次渲染：注入 {{...}} 让 SQL 结果直达 SSTI 读文件](web-generic-ssti-sqli-union-value-jinja-second-render-file-read.md) | verified | high | 2026-12-13 |
| [苹果CMS (MacCMS) 前台搜索 wd 注入 {if-...} 模板标签：经 str_replace 进入 $tpl->H，ifex() 正则提取条件后 @eval 执行](web-generic-ssti-maccms-ifex-template-tag-eval-injection.md) | verified | high | 2026-11-09 |
| [邮件订阅 local part 注入 Twig：FILTER_VALIDATE_EMAIL 接受带引号 local part，双引号内 {{...}} 通过校验进入 createTemplate 触发 SSTI](web-generic-ssti-email-localpart-quoted-filter-validate-bypass-twig.md) | verified | high | 2026-11-17 |
| [金和 JC6 OA 模板预览接口 viewConTemplate 把 code 参数写入临时 .ftl 后立即 FreeMarker 渲染：实体反转不拦 FTL，?new Execute 命令执行](web-generic-ssti-jhsoft-portal-template-preview-freemarker-ftl-rce.md) | verified | high | 2026-12-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
