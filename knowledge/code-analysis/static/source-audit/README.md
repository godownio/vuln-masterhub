# 源码审计

## 这层是什么

按语言/框架的审计思路与危险模式。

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
| [.NET MVC 审计要点：控制器继承会自动继承基类的 ActionFilter，派生类未标注鉴权属性不等于未授权](code-analysis-source-audit-dotnet-mvc-filter-inheritance.md) | verified | high | 2026-11-13 |
| [.NET MVC 白盒审计：aspx Inherits 找 bin DLL、ILSpy 反编译，Global.asax/AreaRegistration 还原路由后全局搜 select/where](code-analysis-source-audit-dotnet-mvc-ilspy-route-search.md) | verified | high | 2026-11-08 |
| [.NET 源码已知时批量定位未授权页面：dir 导出全量 aspx 路径做字典，按响应长度区分可访问与空响应](code-analysis-source-audit-dotnet-aspx-path-dictionary-unauth-enum.md) | verified | medium | 2026-11-15 |
| [AI+SAST 挖掘 Java gadget 链：JavaParser 符号解析 + CHA 数据流 + Neo4j 图谱 + AI 筛选](code-analysis-source-audit-ai-sast-java-gadget-chain-mining.md) | verified | medium | 2026-11-05 |
| [DSL/配置模板攻击面审计：Sprintf 把用户配置拼进 nginx/VCL 解释器，14+3 处注入点批量排查](code-analysis-source-audit-dsl-config-sprintf-injection.md) | verified | high | 2026-11-05 |
| [DTcms「加盐哈希」实为 DES 可逆加密：key/IV 取 MD5(salt) 前 8 字符，审计 Decrypt 流程还原库中口令](code-analysis-source-audit-dtcms-des-md5-salt-password-decrypt.md) | verified | high | 2026-11-15 |
| [Flask 源码预置后门：视图函数里伪装业务变量的 popen + base64 命令，默认账号登录后触发](code-analysis-source-audit-flask-view-popen-base64-backdoor.md) | verified | high | 2026-12-14 |
| [GitHub 开源 CMS 审计降维：按 issue/CVE 历史锁定高频漏洞功能点，沿修复 commit 找残余绕过](code-analysis-source-audit-github-issue-cve-history-audit.md) | verified | high | 2026-12-14 |
| [IDEA Structural Search 跨接口 gadget 类挖掘：模板 + Text/Within type hierarchy 过滤找 Serializable∩Comparator 候选](code-analysis-source-audit-idea-structural-search-cross-interface-gadget-mining.md) | verified | high | 2026-12-10 |
| [Java RMI/JRMP 源码审计：从 createRegistry/exportObject 到 dispatch，定位客户端与服务端反序列化 sink](code-analysis-source-audit-java-rmi-jrmp-deserialization-sink-map.md) | verified | high | 2026-11-14 |
| [Java SSRF 五类 HTTP 客户端 sink 清单：URL.openConnection / fluent Request.Get / OkHttp newCall / DefaultHttpClient.execute / URL.openStream](code-analysis-sast-java-ssrf-five-http-client-sink-inventory.md) | verified | high | 2026-11-08 |
| [Java Web 存储型 XSS 源码审计：从 request.setAttribute/ModelAndView 域共享沿实体 String 字段追到 MyBatis mapper 落库，再回看 JSP EL 未转义输出](code-analysis-source-audit-java-web-stored-xss-request-attribute-modelandview-trace.md) | verified | high | 2026-11-21 |
| [Java Web 源码审计流程：框架指纹识别后沿分层请求链路（action→dao / controller→service→impl→mapper）跟进到 SQL 注入点](code-analysis-source-audit-java-web-request-chain-injection-trace.md) | verified | high | 2026-11-18 |
| [Java 代码审计：从鉴权配置枚举匿名与排除路径，快速定位未授权前台接口](code-analysis-source-audit-java-auth-config-unauth-endpoint-enumeration.md) | verified | medium | 2026-11-06 |
| [Java 反序列化白盒审计：按 7 类解析 sink 关键词（ObjectInputStream.readObject/readUnshared、XMLDecoder.readObject、Yaml.load、XStream.fromXML、ObjectMapper.readValue、JSON.parseObject）定位输入点 → 查 classpath 危险库 → 有则 ysoserial 选链复现](code-analysis-source-audit-java-deser-sink-keyword-audit-ysoserial.md) | verified | high | 2026-12-21 |
| [Java 反编译目录审计前先排除备份类文件：Jadx 目录模式混入 classbak 旧版本代码导致白名单误判](code-analysis-source-audit-java-decompile-classbak-version-mixing.md) | verified | high | 2026-11-11 |
| [Java 预编译防注入的边界：先拼接再 prepareStatement、IN 列表、LIKE 与 ORDER BY 四处仍会注入](code-analysis-source-audit-java-preparedstatement-misuse-in-like-orderby.md) | verified | high | 2026-11-16 |
| [JSF 老 OA 源码审计：*.jsf→*.jsp 路由、ExtAbstractManagedBean 控制器与危险 Servlet 定位](code-analysis-source-audit-jsf-legacy-oa-audit.md) | verified | medium | 2026-11-05 |
| [JSP 老 OA 未授权文件审计：用 Agent Ransack 检索缺失 common.jsp include 与 session 的 JSP，再筛 SQL 拼接](code-analysis-source-audit-jsp-legacy-oa-include-auth-filter.md) | verified | high | 2026-11-08 |
| [PHP 系统按 include 判鉴权：全局对比 require conn.php 与 scan_conn.php 的入口文件，筛出未授权接口](code-analysis-source-audit-php-include-auth-conn-scan-conn.md) | verified | high | 2026-12-11 |
| [Python 命令/代码执行危险函数审计清单：os.system/os.popen、subprocess.*、commands.*、popen2.*、eval/exec、pickle/shelve/marshal、yaml.load](code-analysis-source-audit-python-command-exec-sink-inventory.md) | verified | high | 2026-12-22 |
| [Rust soundness 缺陷审计：四类失效机理与 Miri 验证零 unsafe 代码的 UB](code-analysis-source-audit-rust-soundness-miri.md) | verified | high | 2026-11-05 |
| [SilverLight 应用审计：.xap 即 zip，dnSpy 反编译得到 MainPage/GetSession，顺 WcfServiceClientFactory 找到 .svc 的 DoService 反射分发再审计 BLL](code-analysis-source-audit-silverlight-xap-dnspy-wcf-doservice-dispatch.md) | verified | high | 2026-11-16 |
| [Spring MVC 上传源码审计：全局搜 upload 定位上传方法，追踪原文件名后缀变量 type 的使用点判断白名单是否生效；getRealPath('/upload') 落 Web 根，JSP 上传即执行](code-analysis-source-audit-spring-mvc-upload-suffix-variable-trace.md) | verified | high | 2026-11-21 |
| [Struts2 DispatchAction 继承链鉴权审计：沿 execute→init 覆写链找出未授权 Action 与 JSP 直连入口](code-analysis-source-audit-struts2-dispatchaction-init-auth-chain.md) | verified | medium | 2026-11-07 |
| [ThinkPHP 3.2 存储型 XSS 审计：I() 第三参数 filter 传空或非转义函数（或直接读 $_GET/$_POST/$_REQUEST）绕过默认 htmlspecialchars，数据进 Model add()/save() 落库后未转义回显](code-analysis-source-audit-thinkphp32-i-filter-empty-add-save-stored-xss.md) | verified | medium | 2026-12-22 |
| [ThinkPHP 3.x 源码注入审计：I() 修饰符类型转换与 where() 双形态（字符串拼接 vs escapeString 格式化）](code-analysis-source-audit-thinkphp-i-modifier-where-escape.md) | verified | high | 2026-11-08 |
| [从 1day 特征代码复用批量挖同系统 0day：Multipart 强转与 setOrder 特征全局搜索](code-analysis-source-audit-feature-code-reuse-sibling-sink-mining.md) | verified | high | 2026-11-07 |
| [修复链断裂审计：CVE patch 只加校验不删能力，底层攻击面持续存活并反复出新 CVE](code-analysis-source-audit-additive-cve-fix-chain.md) | verified | high | 2026-11-05 |
| [双路径分歧审计：长度计算/执行共享状态导致缓冲区长度不一致，或编译/运行时编码不一致](code-analysis-source-audit-double-path-state-divergence.md) | verified | high | 2026-11-05 |
| [多版本/多客户 .NET 部署源码对比审计：bin.rar 反编译后按版本 diff 授权特性、saveas 上传与配置开关，定位版本特有漏洞](code-analysis-source-audit-multi-version-dotnet-deployment-diff.md) | verified | high | 2026-11-10 |
| [大型 JDBC/HQL 项目的拼接注入审计：预编译基线与 .append(... + ...) 正则筛选](code-analysis-source-audit-jdbc-hql-concat-regex.md) | verified | medium | 2026-11-05 |
| [海量随机命名 PHP 源码中定位隐藏 WebShell：正则匹配 $_GET/$_POST/$_REQUEST 超全局访问提取参数名 + 逐文件逐参数发 uname 请求看响应是否含 Linux](code-analysis-source-audit-bulk-php-source-regex-superglobal-param-probe-webshell-locate.md) | verified | high | 2026-12-15 |
| [源码预置隐蔽后门审计（赛题改码场景）：模板 hidden input placeholder 嵌反引号 cat /f* 执行回显，与 eval("echo ${auth['nickname']};") 变量插值——改昵称 ${include '/flag'} 读文件；官方源码 diff + flag/cat/eval/exec 关键词 grep](code-analysis-source-audit-awd-backdoor-template-placeholder-backtick-eval-variable-include.md) | verified | high | 2026-12-15 |
| [长上下文 LLM 全项目代码审计：投喂代码库定位 SQL 拼接 sink 并跨文件追溯参数来源](code-analysis-source-audit-llm-long-context-cross-file-sqli-trace.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
