# SAST

## 这层是什么

静态分析工具、规则与误报处理。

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
| [ACAF 式 jar 包自动审计：漏洞 demo 经 ASM 模拟执行抽取 sink 特征 + 手工 passthrough 补链后匹配 Spring 入口污点](code-analysis-sast-acaf-sink-demo-passthrough-feature-audit.md) | verified | high | 2026-11-16 |
| [ASM 栈帧污点模拟的三处修补：new 构造器污染栈顶、集合 add 回写局部变量与 RETURN 只导出参数下标](code-analysis-sast-asm-stack-taint-simulation-constructor-collection-return-fixes.md) | verified | high | 2026-11-16 |
| [AST 调用链深度递增扫描（depth≤3→4）+ 按 sink 分级复现：把链清单变成可验证漏洞清单](code-analysis-sast-ast-chain-depth-escalation-triage.md) | verified | medium | 2026-11-08 |
| [Bandit 开源项目批量漏洞狩猎：GitHub Search API 枚举 Python 项目 + 自定义插件与 imports/calls 黑名单扫描生成 HTML 报告](code-analysis-sast-bandit-custom-plugin-github-batch-scan.md) | verified | high | 2026-11-15 |
| [CodeQL C/C++ 命令注入污点查询：TaintTracking::Configuration 配置 source/sink、包装函数并入 sink、globalValueNumber 对齐校验函数做 isSanitizer](code-analysis-sast-codeql-cpp-system-command-injection-taint.md) | verified | high | 2026-11-17 |
| [CodeQL C/C++ 外部函数污点建模两法：isAdditionalTaintStep 自定义参数到参数传播，或复制 Memcpy.qll 改函数名并在 Models.qll 导入](code-analysis-sast-codeql-cpp-external-function-taint-model.md) | verified | high | 2026-11-17 |
| [CodeQL C/C++ 引用计数缺陷结构查询：FunctionCall 派生类标记 ref_get/ref_put + IfStmt 子类匹配提前 return 未释放与条件分支重复释放](code-analysis-sast-codeql-cpp-refcount-imbalance-ifstmt-pattern.md) | verified | high | 2026-11-17 |
| [CodeQL C/C++ 数组越界查询：ArrayExpr.getArrayOffset 作污点 sink，IfStmt 控制表达式经 globalValueNumber 作 isSanitizer 过滤边界检查](code-analysis-sast-codeql-cpp-array-oob-offset-sink-sanitizer.md) | verified | high | 2026-11-17 |
| [CodeQL isBarrier 泛型净化：把 List<Long> 等简单类型判为净化点消除 SQL 注入误报](code-analysis-sast-codeql-isbarrier-parameterized-simple-type.md) | verified | high | 2026-11-05 |
| [CodeQL Java 默认污点传播缺失的补充：TaintPreservingCallable 与 dataExtensions 库模型](code-analysis-sast-codeql-custom-taint-steps.md) | verified | high | 2026-11-05 |
| [CodeQL path-injection 漏报 JFinal 应用：自定义 RemoteFlowSource 匹配 Controller/BaseController 的 get 前缀 getter](code-analysis-sast-codeql-jfinal-controller-getter-source.md) | verified | high | 2026-12-12 |
| [CodeQL 判定 fastjson 不安全使用 + SCA 三条件定级：版本、外部输入 sink 与 gadget 链](code-analysis-sast-codeql-fastjson-unsafe-use-sca-triage.md) | verified | high | 2026-11-17 |
| [CodeQL 启发式挖 Spring MVC 水平越权：筛选未调用 HttpSession.getAttribute 的 Controller 方法](code-analysis-sast-codeql-spring-horizontal-authz-session-attribute.md) | verified | medium | 2026-11-07 |
| [CodeQL 审计 C 消息协议处理函数：CommandHandlerTable/MessageHandlerFunction 表驱动建模作 source，DataFlow/TaintTracking 查数组偏移越界、未校验长度参数与减法下溢](code-analysis-sast-codeql-c-message-handler-table-request-taint.md) | verified | high | 2026-12-16 |
| [CodeQL 挖 Log4j JNDI 注入：Logger 单参数日志方法作 source + Context.lookup sink，补 createEvent→LoggerConfig.log 污点边才能检出 Log4Shell 链](code-analysis-sast-codeql-log4j-jndi-logger-source-taint.md) | verified | high | 2026-11-16 |
| [CodeQL 挖掘 Spring @RequestBody 大量赋值：未显式调用 setter 的数据流查询](code-analysis-sast-codeql-spring-mass-assignment-query.md) | verified | high | 2026-11-05 |
| [CodeQL 数据流断点修复：AdditionalTaintStep 四类补边（getter/setter、Mapper、参数入对象、实例化）+ Partial flow 半程定位 + 官方 path-injection 规则的 guarded/sanitizer guard](code-analysis-sast-codeql-additionaltaintstep-partialflow-path-injection.md) | verified | high | 2026-11-16 |
| [CodeQL 枚举 Spring Controller 缺失自定义鉴权注解：以 PowerJob @ApiPermission 为例](code-analysis-sast-codeql-spring-missing-auth-annotation.md) | verified | high | 2026-11-07 |
| [CodeQL 枚举 Spring MultipartFile 上传点：注解与参数类型定位文件上传面](code-analysis-sast-codeql-spring-multipartfile-upload-endpoints.md) | verified | high | 2026-11-05 |
| [CodeQL 枚举反射调用面：按 public + 无参构造 + String 参数 + 包名白名单筛选被任务调度器反射调用的可利用方法](code-analysis-sast-codeql-reflection-invokable-method-surface.md) | verified | high | 2026-11-09 |
| [CodeQL 查 Java 命令注入：@RequestMapping/@PathVariable 作 source、ArgumentToExec（ProcessBuilder）作 sink、调用实参→返回值补边复现 1day](code-analysis-sast-codeql-java-spring-pathvariable-processbuilder-command-injection.md) | verified | medium | 2026-11-21 |
| [CodeQL 查跨消息两阶段路径遍历：字符串库函数补边 + FileOpenFunction 路径参数 sink，污点断链时改用 mayCallFunction 调用图枚举 handler→fopen/open](code-analysis-sast-codeql-c-cross-message-path-traversal-callgraph.md) | verified | high | 2026-12-16 |
| [CodeQL 自定义 QL 还原 Spring 完整 Web 路径：类级 + 方法级注解拼接的接口清单](code-analysis-sast-codeql-spring-bindpath-route-inventory.md) | verified | high | 2026-11-17 |
| [CodeQL 自定义 source 用 ActiveThreatModelSource，避免漏掉 ServletRequest.getParameter 等库模型源](code-analysis-sast-codeql-active-threat-model-source-coverage.md) | verified | high | 2026-11-05 |
| [CodeQL 追踪 Bean Validation 消息 EL 注入：source 取 ConstraintValidator.isValid 首参、sink 取 buildConstraintViolationWithTemplate 首参，补 getter/keySet/HashSet/retainAll 集合传播边后才报出](code-analysis-sast-codeql-bean-validation-constraint-message-el-taint.md) | verified | high | 2026-11-22 |
| [CodeQL 追踪 Struts OGNL 注入：ActionProxy source、OgnlUtil sink 与字段跨函数污点桥接](code-analysis-sast-codeql-struts-ognl-taint-modeling.md) | verified | high | 2026-11-05 |
| [CodeQL/QL 查 XNU 网络数据 bcopy 溢出：DataFlow source=mbuf_data、sink=__builtin___memmove_chk 源指针且大小未过 checkedSize，用 Guards 控制流 + globalValueNumber + min()/lowerBound 谓词过滤已做边界检查的调用](code-analysis-sast-codeql-bcopy-mbuf-data-guarded-size-predicate.md) | verified | medium | 2026-12-20 |
| [CodeQL_n1ght 从 jar 建库 + 接口分派补边：Controller→Impl→DAO getConnection 查 JDBC 注入](code-analysis-sast-codeql-n1ght-jar-controller-interface-sink.md) | verified | high | 2026-11-07 |
| [doop app-only + information-flow 规则改造识别 Commons Text CVE-2022-42889 污点流（replace → ScriptStringLookup → ScriptEngine.eval）](code-analysis-sast-doop-app-only-commons-text-taint-flow.md) | verified | high | 2026-11-15 |
| [Fortify ControlflowRule 状态机检测 C/C++ 引用计数泄漏与重复释放](code-analysis-sast-fortify-controlflow-refcount-rule.md) | verified | medium | 2026-11-17 |
| [Fortify 自定义 C/C++ 污点规则：DataflowSource/Sink/Cleanse/Passthrough 与 CharacterizationRule 结构树建模](code-analysis-sast-fortify-custom-taint-rules.md) | verified | high | 2026-11-17 |
| [Joern C/C++ 源码扫描：免编译建 CPG，reachableByFlows 查命令注入数据流并过滤 sanitizer 误报](code-analysis-sast-joern-c-cpp-reachablebyflows-sanitizer-filter.md) | verified | high | 2026-11-17 |
| [JSP Webshell 的 ASM 全程序污点查杀：Jasper 编译 + _jspService 参数判定 + 字符串常量模拟还原反射调用](code-analysis-sast-jsp-webshell-jasper-taint-reflection-string-emulation.md) | verified | high | 2026-11-16 |
| [LGTM/QL 自定义 FlowSource 检测框架封装的反序列化：以 ContentTypeHandler.toObject 首参作污点源 flowsTo UnsafeDeserializationSink（检出 Struts CVE-2017-9805）](code-analysis-sast-ql-contenttypehandler-toobject-flowsource-unsafe-deserialization.md) | verified | high | 2026-12-22 |
| [MyBatis SQL 注入 sink 提取：遍历 classpath 解析 Mapper XML/注解的 ${} 拼接点，按 @Param/JavaBean/Map/List 映射到方法参数](code-analysis-sast-mybatis-mapper-sql-concat-sink-extraction.md) | verified | medium | 2026-11-09 |
| [nginx 双引擎状态不一致自动化检测：配置语义 + 源码模式 + 状态追踪 + 溢出断言四层扫描](code-analysis-sast-nginx-dual-engine-state-scanner.md) | verified | high | 2026-11-05 |
| [PHP 5 扩展层污点传播与 sink 检测：ZEND_USER_OPCODE 钩 include/eval 查 op1 标记，覆写 CG(function_table) 内置函数 handler 在返回时重打标记](code-analysis-sast-php-extension-opcode-hook-taint-propagation.md) | verified | medium | 2026-12-17 |
| [PHP 混淆大文件 POP 链自动定位：AST 调用图补充 __call/__invoke 动态分发 + 方法内变量污点状态找 __destruct→readfile](code-analysis-sast-php-ast-magic-method-callgraph-taint-ctf.md) | verified | medium | 2026-11-16 |
| [phply + Neo4j 构建 PHP 调用图：PHP7→5 语法降级、命名空间消解与 Controller→危险函数链查询](code-analysis-sast-phply-neo4j-php-callchain-sink-query.md) | verified | medium | 2026-11-07 |
| [QL 污点跟踪挖 XNU m_copydata 越界：TaintTracking source=m_mtod（mtod 宏数据指针），sink=名称匹配 %copydata 的调用 getArgument(2)（第 3 个实参，size 参数），手工构建 XNU QL 快照后用 QL for Eclipse 运行，9 条结果中命中 icmp_error 溢出](code-analysis-sast-ql-mcopydata-tainted-size-m-mtod-xnu.md) | verified | medium | 2026-12-20 |
| [QL 验证 SpEL 注入补丁完整性：ActionConfiguration.callAlwaysPerformsAction + dominates 判断 verifyPath 是否支配全部求值路径，flowsTo 追出未校验字段 from 流入 parseExpression，polyCalls 找 TypedSpelPath 之外漏网的 Evaluate 调用](code-analysis-sast-ql-spel-verifypath-dominance-fix-completeness.md) | verified | high | 2026-12-20 |
| [QLCoder：LLM Agent + CodeQL LSP/RAG 从 CVE 元数据迭代合成污点查询](code-analysis-sast-qlcoder-llm-codeql-query-synthesis.md) | verified | medium | 2026-11-06 |
| [RIPS v0.55 PHP token 流规范化：token_get_all 后的删除/重写、数组键折叠、控制结构补括号与三元裁剪](code-analysis-sast-rips-php-token-stream-normalization.md) | verified | high | 2026-11-09 |
| [RIPS v0.55 source/sink 污点扫描：15 类规则、净化函数与 $var()/$$var 回溯](code-analysis-sast-rips-source-sink-taint-scan.md) | verified | high | 2026-11-09 |
| [SCA 代码同源（克隆）检测：克隆类型 1-4 与文本/Token/AST/度量/PDG 算法的覆盖边界，片段级关联二次开发开源组件的漏洞代码](code-analysis-sast-sca-code-clone-homology-detection.md) | verified | medium | 2026-11-14 |
| [SCA 告警到 SAST/DAST 验证建议：LLM Agent 多源证据检索与可达性规则生成](code-analysis-sast-sca-llm-agent-reachability-verification.md) | verified | medium | 2026-11-07 |
| [Semgrep 代码审计落地：本地 semgrep-rules 离线扫描、Pro 规则/引擎登录门槛与 --metrics 隐私控制](code-analysis-sast-semgrep-offline-rules-pro-engine-privacy.md) | verified | high | 2026-11-13 |
| [Semmle QL 变体分析：SafeInt<int>(x + y) 先溢出后构造——自定义 SafeInt / PotentialOverflow 递归 QL 类匹配「潜在溢出表达式的父节点是 SafeInt 构造函数调用」](code-analysis-sast-semmle-ql-safeint-constructor-argument-overflow.md) | verified | medium | 2026-12-20 |
| [Semmle QL 变体分析：无符号窄类型加法溢出检查 x + y < x 因整型提升失效——QL 查 AddExpr 与关系运算共用操作数、操作数类型宽度小于 4 字节且无显式转换](code-analysis-sast-semmle-ql-integral-promotion-overflow-check.md) | verified | medium | 2026-12-20 |
| [Semmle QL 控制流+调用图查询：JS 重入到 UAF——GetTypedArrayBuffer 取的指针在调用了可达 MethodCallToPrimitive 的 Chakra 函数之后仍被使用（Edge/Chakra）](code-analysis-sast-semmle-ql-js-reentrancy-uaf-typedarraybuffer.md) | verified | medium | 2026-12-20 |
| [tabby + Neo4j 从 Controller 入口批量查询危险 sink 调用链](code-analysis-sast-tabby-neo4j-controller-sink-callchain.md) | verified | medium | 2026-11-05 |
| [Tabby 1.2 + tabby-path-finder 实战：IS_ENDPOINT/IS_SINK 检索、findPath 单节点限制与 new/HAS 图语义陷阱](code-analysis-sast-tabby-1-2-pathfinder-endpoint-sink-pitfalls.md) | verified | high | 2026-11-12 |
| [Tai-e Java 白盒污点分析工程化：classpath 分离 + 路由 source 提取 + 入口注入 + only-app 断链补全](code-analysis-sast-taie-java-taint-audit-toolchain.md) | verified | high | 2026-11-06 |
| [Tai-e MyBatis 字段级污点匹配与传播补全：JavaBean 字段 sink + SpringMVC 入参字段造污点 + Map/List/setter transfers](code-analysis-sast-taie-mybatis-field-taint-propagation.md) | verified | medium | 2026-11-09 |
| [Tai-e 分析 Servlet 容器应用：@WebServlet 入口注入 + RequestFacade/ResponseFacade mock + doX 请求参数 source](code-analysis-sast-taie-servlet-container-entrypoint-taint.md) | verified | medium | 2026-11-09 |
| [Tai-e 手工入口点分析 JavaWeb 方法：mock 参数必须是形参接口的实现类、source 方法必须在具体类中声明或重写](code-analysis-sast-taie-custom-entrypoint-mock-source-type-matching.md) | verified | medium | 2026-11-12 |
| [Tai-e 指针分析支持 MyBatis 抽象 Mapper：MockObj 补调用边 + 抽象方法空 IR + SinkHandler 收集注解 SQL](code-analysis-sast-taie-mybatis-abstract-mapper-sink-analysis.md) | verified | medium | 2026-11-09 |
| [Tai-e 指针分析补全 Spring 控制反转（CHA 启发式）：onPhaseFinish 给空指向集的 invokeinterface 接收者注入实现类 MockObj](code-analysis-sast-taie-spring-di-cha-mockobj-callgraph.md) | verified | high | 2026-11-11 |
| [Tai-e 注入自定义 MyBatis ${} sink：在 TaintConfig.deserializeSinks 的 unmodifiableList 包装前 addAll，SinkHandler 内直接 add 会抛异常](code-analysis-sast-taie-mybatis-dollar-sink-inject-taintconfig.md) | verified | high | 2026-11-10 |
| [Tai-e 精确建模 Spring 注解注入：@Resource/@Autowired/@Inject 注入点 + @Service/@Component 实现类 + LoadField 返回值指向集](code-analysis-sast-taie-spring-annotation-injection-loadfield-modeling.md) | verified | high | 2026-11-11 |
| [Tai-e 自定义程序分析扩展提取 Spring Controller API：MethodAnalysis/ClassAnalysis/ProgramAnalysis + tai-e-analyses.yml 注册 + 注解路由解析](code-analysis-sast-taie-custom-program-analysis-api-extraction.md) | verified | high | 2026-11-10 |
| [Tai-e 静态污点分析检测 Log4Shell：日志入口 call source + InitialContext/JndiManager lookup sink + StringBuilder 等 transfer 补齐](code-analysis-sast-taie-log4shell-taint-detection.md) | verified | medium | 2026-11-12 |
| [wJa 对闭源 Spring jar 的白盒污点跟踪加黑盒验证：反编译调用链到 JdbcTemplate.query，注解拼 URL 后布尔盲测确认](code-analysis-sast-wja-jar-taint-blackbox-spring-sqli-ssrf.md) | verified | high | 2026-11-16 |
| [本地 CodeQL 建库失败时借 GitHub Actions 远程建库：加载自定义 qlpack 查询并上传数据库 artifact 供本地复用](code-analysis-sast-codeql-github-actions-remote-build-custom-queries.md) | verified | medium | 2026-11-14 |
| [机器学习 JSP/JSPX Webshell 检测：Tomcat JspC 离线把 jsp/jspx 编译成 java，JavaParser 取 AST 结构节点序列 + CountVectorizer(1-3gram)/TF-IDF 向量化，XGBoost/随机森林/MLP 二分类（632 黑 / 470 白，F1 ~0.98-0.988）](code-analysis-sast-jsp-jspx-ast-token-tfidf-ml-webshell-detection.md) | verified | high | 2026-12-15 |
| [机器学习 PHP Webshell 检测：PHP-Parser 取 AST 节点类名/参数语义序列，修复短标签 <? 片段再解析，TF-IDF + 随机森林/XGBoost/MLP 二分类](code-analysis-sast-php-ast-node-sequence-tfidf-ml-webshell-detection.md) | verified | medium | 2026-12-15 |
| [深度学习白盒漏洞检测：VLD 字节码切片 + word2vec + Bi-LSTM 孪生网络按漏洞模板相似度判定（PHP 示例）](code-analysis-sast-deep-learning-bytecode-slice-bilstm-siamese.md) | verified | medium | 2026-11-17 |
| [用 CodeQL 定位反序列化链：Serializable 类入口 → ClassInstanceExpr 定位调用方 → 按方法名匹配 exeCmd/deserialize 定义 sink，RemoteFlowSource 接 cookie 形成完整 path-problem](code-analysis-sast-codeql-deserialization-named-method-sink.md) | verified | high | 2026-11-08 |
| [用 GitHub code-scanning API 直接下载开源项目的 CodeQL 数据库，本地跑自定义查询做定向代码审计](code-analysis-static-codeql-database-download-github-api-local-query.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
