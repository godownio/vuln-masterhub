# 漏洞挖掘

## 这层是什么

漏洞模式、根因分析与挖掘方法。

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

- [漏洞模式](pattern/README.md) —— 常见漏洞模式与代码特征。
- [CVE 根因](cve-root-cause/README.md) —— 从 CVE 反推根因与利用条件。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [AGENT-MINER 以 Agent 制 Agent：LangGraph 白盒审计 AI 智能体源码 + 自动 PoC/测试环境验证闭环](code-analysis-vuln-discovery-agent-miner-langgraph-whitebox-audit-poc-verification.md) | verified | medium | 2026-11-06 |
| [AI 代码审计工作流：AST Source→Sink 链路提取 + 逐链独立 LLM 分析 + 鉴权专项 + 二次反思补漏](code-analysis-vuln-discovery-ast-chain-per-link-llm-audit-workflow.md) | verified | medium | 2026-11-06 |
| [AI 辅助 Linux 内核 0day 挖掘：/boot/config 与 kernelCTF 目标选取 + Claude CTF 式提示 + 人工方向引导](code-analysis-vuln-discovery-ai-assisted-kernel-0day-claude.md) | verified | medium | 2026-11-06 |
| [AI 驱动的 Java 1Day 挖掘：配置/语言/代码/依赖四维拆解与原子 Agent 编排](code-analysis-vuln-discovery-ai-java-1day-four-dimension-agent-orchestration.md) | verified | medium | 2026-11-06 |
| [angr 符号执行挖堆漏洞：hook malloc/free 记录堆操作 + action history 检测 double free/UAF](code-analysis-vuln-discovery-angr-alloc-free-hook-double-free-uaf-detection.md) | verified | medium | 2026-12-14 |
| [angr 符号执行挖多个栈溢出：按 leave/ret 检测栈帧并保存/恢复 rbp，避免 unconstrained 提前终止路径](code-analysis-vuln-discovery-angr-stack-frame-restore-multi-overflow.md) | verified | high | 2026-12-14 |
| [AutoCVE 一键 CVE 挖掘：目标数量驱动的 Recon/Scan/Triage/Finding/Verification 多 Agent 编排](code-analysis-vuln-discovery-autocve-target-count-multi-agent-orchestration.md) | verified | medium | 2026-11-06 |
| [ChatGPTScan 式多文件批量代码审计：spliter 分文件 + pom 依赖清单喂入，GPT 按 source-sink-dataflow 跨 Controller/Service/Impl 关联并输出带 URL 的 PoC](code-analysis-vuln-discovery-chatgptscan-multifile-sast-prompt.md) | verified | high | 2026-11-14 |
| [claude-code-security-skills 三阶段审计：19 条硬排除 + 17 条先例 + 置信度 ≥7 的 AI 代码审计误报过滤流程](code-analysis-vuln-discovery-claude-security-skills-three-phase-filter.md) | verified | high | 2026-11-06 |
| [Cursor 代码审计 Skill 体系：P0-P3 Grep 规则、语言路由与 MCP 工具集成](code-analysis-vuln-discovery-cursor-code-audit-skill-system.md) | verified | high | 2026-11-06 |
| [GadgetInspector 自动化挖链的 ASM 污点分析与改造要点：继承方法、路径爆炸、transient、动态代理与 Source/Sink 增强](code-analysis-vuln-discovery-gadgetinspector-taint-analysis-improvements.md) | verified | high | 2026-11-16 |
| [IDN Spoof 漏洞自动化挖掘：渲染全部 Unicode 字符做感知哈希筛同形字，再用移植的 Chromium Spoof Check 验证候选域名能否绕过地址栏 Punycode 化](code-analysis-vuln-discovery-idn-spoof-homoglyph-perceptual-hash-mining.md) | verified | medium | 2026-12-19 |
| [javalang AST 扫描 jar 依赖：按 Fastjson AutoType 约束自动筛选 JNDI lookup Gadget 候选](code-analysis-vuln-discovery-javalang-ast-fastjson-jndi-gadget-scanner.md) | verified | medium | 2026-11-16 |
| [LLM 驱动 Python 代码审计（VulnHuntr）：五阶段 prompt + Jedi 上下文补全 + 置信度评分与检测边界](code-analysis-vuln-discovery-llm-sast-vulnhuntr-python-audit-pipeline.md) | verified | medium | 2026-11-05 |
| [LLM 驱动黑盒 RCE 探测闭环：生成 payload → 发送 → 读响应判定 → 按反馈迭代调整（判定必须人工复核）](code-analysis-vuln-discovery-llm-blackbox-rce-adaptive-probe-loop.md) | verified | low | 2026-11-08 |
| [LLMSAN：强制 LLM 输出数据流路径并用四类 Sanitizer 过滤漏洞检测幻觉](code-analysis-vuln-discovery-llmsan-dataflow-path-sanitizer-pipeline.md) | verified | medium | 2026-11-06 |
| [PHP POP 链手工追踪方法：从 __destruct 入口经 __toString/__call 接类，再反向回溯危险函数的可控参数链](code-analysis-vuln-discovery-php-pop-chain-manual-tracing.md) | verified | high | 2026-11-14 |
| [SARIF 汇聚 Semgrep/CodeQL 告警 + 局部代码与规则描述构造 prompt：LLM 复核压误报，放宽 sink 规则扩召回](code-analysis-vuln-discovery-sarif-sast-llm-alert-triage.md) | verified | medium | 2026-11-09 |
| [Struts2 OGNL 求值点离线单元测试复现：用 XWorkTestCase 容器 + OgnlValueStack/ActionContext 直调 LocalizedTextUtil.findText 缺失键回退，开关 allowStaticMethodAccess 对比沙箱与清黑名单绕过](code-analysis-vuln-discovery-struts-localizedtext-ognl-unit-test-harness.md) | verified | medium | 2026-12-20 |
| [Tabby 论文算法：CPG（ORG+PCG+MAG）与可控性剪枝 + Gadget 链回溯（Action/LocalMap/PP/TC/Expander/Evaluator）](code-analysis-vuln-discovery-tabby-cpg-controllability-gadget-chain-algorithm.md) | verified | high | 2026-11-09 |
| [tabby 调用链 xlsx + 自定义 MCP/Skill 按链回传方法源码给 LLM 审计](code-analysis-vuln-discovery-tabby-chain-mcp-skill-llm-audit.md) | verified | medium | 2026-11-06 |
| [内核 double fetch 漏洞挖掘：Bochs 插桩记录内存访问日志（bochspwn），同一用户地址短时间两次内核读即候选，剔除 ProbeForWrite 探针并按 repeated 展开连续读](code-analysis-vuln-discovery-kernel-double-fetch-bochspwn-bochs-memory-log-detection.md) | verified | medium | 2026-12-16 |
| [内核未初始化信息泄露漏洞挖掘：五类未初始化/整块拷贝模式 + bochspwn-reloaded（Bochs 插桩 shadow memory 污点追踪）检测设计](code-analysis-vuln-discovery-kernel-uninitialized-infoleak-bochspwn-reloaded-taint.md) | verified | medium | 2026-12-16 |
| [动态代码审计的 HTTP 盲攻击：向输入点塞带外部域名的 payload（ping -c 1 xxx.pw / url=http://xxx.pw / XXE SYSTEM http://xxxx.pw/text.txt），看 DNS 记录有没有解析即可判定命令执行/SSRF/XXE（含隐藏的定时任务）](code-analysis-vuln-discovery-http-blind-dns-probe-ssrf-xxe-cmdi.md) | verified | medium | 2026-12-20 |
| [反序列化 gadget 挖掘的三个 source 点：readObject/readResolve/readExternal 的调用路径与筛选规则](code-analysis-vuln-discovery-java-deser-three-source-points.md) | verified | high | 2026-11-15 |
| [多 Agent 对抗式漏洞挖掘流水线：Finder/Refuter/Reproducer + 证据卡与置信度分级](code-analysis-vuln-discovery-multi-agent-adversarial-pipeline.md) | verified | medium | 2026-11-05 |
| [大型浏览器代码库的漏洞挖掘范围收敛：先读公开文献做初步侦察，按“漏洞高度可利用”选定 JavaScriptCore，再把 WebKit 300 万行缩到 runtime 目录约 7 万行](code-analysis-vuln-discovery-browser-codebase-scope-reduction-jsc-runtime.md) | verified | medium | 2026-12-20 |
| [日志驱动的动态审计 fuzz：Burp Intruder 把正常/畸形/PoC 数据（公开 fuzzing 字典）批量打进 web api，再聚合数据库日志、危险函数参数日志、auditd 日志、DNS 日志、Web 报错日志找潜藏漏洞](code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit.md) | verified | medium | 2026-12-20 |
| [用 CodeQL path-problem + DataFlow 污点传播挖掘「反序列化→二次反序列化」gadget 桥链](code-analysis-vuln-discovery-codeql-pathproblem-taint-gadget-chain-mining.md) | verified | medium | 2026-11-07 |
| [用 CodeQL 从 sink 逐段反查挖掘 Java 反序列化 gadget 链](code-analysis-vuln-discovery-codeql-java-gadget-chain-mining.md) | verified | medium | 2026-11-05 |
| [用 CodeQL 结构递归从 fastjson getter/setter 入口挖 JNDI lookup 链：额外匹配方法参数中的匿名类，产出 shiro JndiObjectFactory / commons-configuration getBaseContext 等 gadget 候选](code-analysis-vuln-discovery-codeql-fastjson-getter-jndi-anonymous-class-sink.md) | verified | medium | 2026-12-14 |
| [用 Tabby 代码属性图查询挖掘 Java 反序列化 gadget 链](code-analysis-vuln-discovery-tabby-cpg-gadget-chain-mining.md) | verified | high | 2026-11-05 |
| [白盒审计局部动态验证：AST 抽取函数 + mock sink 的 Fuzzing Harness](code-analysis-vuln-discovery-local-fuzzing-harness-function-extraction.md) | verified | high | 2026-11-05 |
| [系统化搜索 PHP disable_functions 绕过的自动化方法：抽取内置函数参数类型（ReflectionFunction / frida hook zend_parse_parameters / GDB 读 ZPP 宏 zifargs / 报错信息推断 zifargs_error）→ strace 跟踪 execve 找出会起子进程的函数（mail() → /bin/sh → sendmail）→ 配 putenv+LD_PRELOAD 绕过](code-analysis-vuln-discovery-php-disable-functions-bypass-auto-discovery.md) | verified | medium | 2026-12-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
