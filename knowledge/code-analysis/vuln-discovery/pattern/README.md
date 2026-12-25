# 漏洞模式

## 这层是什么

常见漏洞模式与代码特征。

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
| [Coccinelle 静态模式匹配挖 Linux/FreeBSD 内核 double fetch：trans_func 两次取数 + Rule0-5 精化规则，覆盖 type selection/size checking/shallow copy](code-analysis-vuln-discovery-pattern-coccinelle-double-fetch-static-matching.md) | verified | medium | 2026-12-15 |
| [FFM MemorySegment 裸指针被 native 滞留导致 Arena 关闭后悬挂读写](code-analysis-vuln-discovery-ffm-native-pointer-retention.md) | verified | high | 2026-11-05 |
| [HTML 实体编码器两遍处理不一致堆溢出（CVE-2018-13381）：长度计算把 &#...; 当已编码 token，编码循环只认 < > ( ) #，&#<<<; 撑爆堆缓冲](code-analysis-vuln-discovery-fortigate-cve-2018-13381-html-entity-encode-mismatch-heap-overflow.md) | verified | high | 2026-12-15 |
| [JNDI 高版本本地工厂挖掘：枚举依赖中实现 javax.naming.spi.ObjectFactory 的类，追踪 getObjectInstance 到 JDBC/JNDI/文件等危险 sink](code-analysis-vuln-discovery-jndi-objectfactory-local-factory-mining.md) | verified | medium | 2026-11-16 |
| [PDF 阅读器 JS getter 重入 UAF 模式：Object.defineProperty getter 里 closeDoc() 释放文档对象，createIcon/addField 后续遍历或赋值已释放对象](code-analysis-vuln-discovery-pattern-javascript-getter-reentrancy-uaf-pdf-api.md) | verified | medium | 2026-12-17 |
| [Python 安全规则列表漏逗号导致隐式字符串拼接](code-analysis-vuln-discovery-python-adjacent-string-concat.md) | verified | high | 2026-11-04 |
| [Ruby 不安全递归合并导致类污染：经 class→superclass→subclasses 穿越改写任意类的实例变量](code-analysis-vuln-discovery-ruby-recursive-merge-class-pollution.md) | verified | medium | 2026-11-08 |
| [Source 引擎 BSP 地形位移 lump 解析堆溢出：CVirtualTerrain::LevelInit 按文件内 numDisplacements 循环写 m_dispHullOffset（容量为 g_DispCollTreeCount），release 版 Assert 被去掉](code-analysis-vuln-discovery-pattern-source-engine-bsp-displacement-numdisplacements-heap-overflow.md) | verified | medium | 2026-12-20 |
| [strcpy 源/目标重叠的未定义行为：glibc SSE2 实现按块复制读入已覆盖字节，字符串左移产生重复/错位数据并可放大为越界](code-analysis-vuln-discovery-strcpy-overlap-sse2-block-copy.md) | verified | high | 2026-12-14 |
| [上传校验复合条件优先级错误：&& 只绑定最后一个 Content-Type 分支，扩展名白名单名存实亡](code-analysis-vuln-discovery-php-upload-condition-precedence-whitelist.md) | verified | high | 2026-11-10 |
| [同产品两份后缀策略并存：从「弱的那一份被实际调用」找上传绕过入口](code-analysis-vuln-discovery-duplicate-extension-policy-divergence.md) | verified | high | 2026-11-08 |
| [存储抽象层边界审计：校验调用点、条件化 sanitize 与可热写安全配置](code-analysis-vuln-discovery-storage-boundary-audit-pattern.md) | verified | high | 2026-11-05 |
| [搜狗输入法 .ssf 皮肤包 decoded_data_size+8 32 位整数溢出：分配过小缓冲区后 zlib 解压写入造成堆溢出](code-analysis-vuln-discovery-pattern-ssf-skin-decoded-size-plus8-int-overflow-heap-overflow.md) | verified | medium | 2026-12-17 |
| [标志驱动的类型混淆模式：按 isCrossAdapter 分配 0xE8/0xC0 并写 0x20 标记，消费侧只验标记不验实际大小——CVE-2018-8405 dxgkrnl 越界写](code-analysis-vuln-discovery-flag-driven-allocation-size-type-confusion.md) | verified | medium | 2026-11-20 |
| [空集合上的真空授权：循环体检查、短路与 every 恒真的审计模式](code-analysis-vuln-discovery-vacuous-authorization-empty-collection.md) | verified | high | 2026-11-05 |
| [跨语言解压 API 默认不安全清单：Zip Slip sink 识别与穿越条目构造](code-analysis-vuln-discovery-default-insecure-archive-extract-api.md) | verified | high | 2026-11-07 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
