---
id: code-analysis-source-audit-idea-structural-search-cross-interface-gadget-mining
title: IDEA Structural Search 跨接口 gadget 类挖掘：模板 + Text/Within type hierarchy 过滤找 Serializable∩Comparator 候选
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: idea-structural-search-cross-interface-gadget-mining
tags:
- java
- code-audit
- gadget
- deserialization
- idea
- structural-search
- shiro
- audit-tooling
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T00:59:58+08:00'
  notes: 已对照原文及关键图（01/02/04/05/12/20/25/28）核对：模板 class $A$ implements I1,I2、Text 全限定接口名+Within type hierarchy 过滤、Edit→Find→Search Structurally 菜单路径、13 个候选（BeanComparator/CaseInsensitiveComparator/BooleanComparator 等）及 Shiro CB 变体 payload 均与原文一致；未实际在 IDEA 中复现搜索与 payload。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-idea-structural-search-cross-interface-gadget-mining/
draft: false
kb_aliases:
- IDEA 结构搜索
- Structural Search gadget 挖掘
- 跨接口类查询
- Serializable Comparator 交集
- Shiro CB 替代类
- BeanComparator 候选挖掘
---

## 一句话结论

在 Java 反序列化链学习中需要"同时实现多个接口且版本兼容"的 gadget 类时，用 IDEA Structural Search 的模板 `class $A$ implements $I1$,$I2$ {}` 配合两个变量过滤器 `Text = java\.util\.Comparator` / `Text = java\.io\.Serializable`（勾选 Within type hierarchy）即可在项目与依赖源码中一次性交叉筛出候选类，把 Shiro550 CommonsBeanutils 链的备选类从上百个缩到十几个（BeanComparator、CaseInsensitiveComparator、BooleanComparator 等），再逐个构造 payload 验证。

## 原理

- **AST 级匹配而非正则**：Structural Search 按 Java 语法树匹配模板，`$VAR$` 是模板变量，可代表任意标识符/表达式；相比 Find in Files 的纯文本正则，它能区分同名但不同包的接口（如 `java.util.X` 与 `java.io.X`），也能匹配 `implements java.util.Comparator` 这种全限定写法，避免漏报/误报。
- **过滤器是关键**：双击变量添加过滤规则：`Text` 用全限定类名或正则限定变量文本；勾选 `Within type hierarchy` 后把间接实现该接口的类也纳入（不勾只匹配直接 implements）；`Type` 限定变量类型；`Reference` 限定被注解/被引用等关系；`Script` 用 Groovy 表达式（如 `!__context__.interface && !__context__.enum`）做复杂条件；`Count` 限定出现次数。
- **依赖源码必须先下载**：搜索范围包含 Maven 依赖时，需要在 IDEA 中下载依赖的 Sources 与 Documentation，否则依赖里的类不会参与结构搜索。
- **为什么适合 gadget 挖掘**：反序列化链对 gadget 类常有多个硬条件（实现 Serializable、实现 Comparator、无危险副作用、目标环境依赖版本存在），这类"多接口交集 + 版本可用"的筛选正是结构搜索的强项；编辑器区会实时匹配当前文件，便于边写模板边验证语法。
- 实战案例中模板 `class $A$ implements $Interface1$,$Interface2$ {}` 加 Text 过滤后返回 13 个候选，再用 PriorityQueue + BooleanComparator + AttrCompare + TemplatesImpl 构造的 Shiro CB 变体验证可用。

## 触发条件

- 目标为 Java 项目（Maven/Gradle），IDEA 能索引项目并已下载依赖源码。
- 挖掘目标可用"类声明/接口实现/注解/方法调用"等 AST 结构表达（gadget 类筛选、审计 sink 定位）。
- 已知链对 gadget 类的接口/版本约束，需要一个候选集合再人工验证。

## 利用步骤

1. `Edit → Find → Search Structurally` 打开结构搜索，模板写 `class $A$ implements $Interface1$,$Interface2$ {}`。
2. 双击 `$Interface1$` 添加 `Text` 过滤 `java\.util\.Comparator`，勾选 `Within type hierarchy`；`$Interface2$` 同理过滤 `java\.io\.Serializable`。
3. `Target` 选 class，`Scan Scope` 选 In Project（或指定模块/目录），搜索。
4. 从结果中按依赖版本与副作用排除不可用类，保留候选（如 BeanComparator、CaseInsensitiveComparator、BooleanComparator）。
5. 用候选类构造序列化 payload 验证（例如 Shiro CB 变体：PriorityQueue + BooleanComparator + AttrCompare + TemplatesImpl，反射设置 comparator/property/queue 字段）。
6. 需要复用模板时保存到 IDE/项目（Save Template in IDE or Project），团队可通过 VCS 同步。

## PoC

```text
# Structural Search 模板与变量过滤器
class $A$ implements $Interface1$,$Interface2$ {}

$Interface1$: Text = java\.util\.Comparator   (Within type hierarchy 勾选)
$Interface2$: Text = java\.io\.Serializable   (Within type hierarchy 勾选)
Target = class; Scan Scope = In Project
```

```java
// 候选类验证（Shiro CB 变体，节选）
BeanComparator comparator = new BeanComparator("class");
Comparator booleanComparator = new BooleanComparator(true);
PriorityQueue<Object> queue = new PriorityQueue<>(2, booleanComparator);
queue.add(true); queue.add(false);
setFieldValue(queue, "comparator", comparator);
setFieldValue(comparator, "property", "outputProperties");
setFieldValue(comparator, "comparator", new AttrCompare());
setFieldValue(queue, "queue", new Object[]{templatesImpl, templatesImpl});
```

## 变体与关联

- 重量级替代：CodeQL、Tabby（需要建库/打包，学习成本高，默认不连依赖一起查）；手工按 readObject 入口反查同名方法（库内已有手工 gadget 链挖掘卡）；AI+SAST（JavaParser/CHA/Neo4j）批量挖链（库内已有卡）。
- 结构搜索同样可用于审计：按 sink 模式（如 `Runtime.getRuntime().exec($X$)`）、注解（`@RequestMapping`）、危险调用链模板做批量定位。
- 其他支持 AST 搜索的 IDE/工具（Eclipse、VS Code 插件）思路相同，差别在模板语法。

## 检测与防御

- 防守方：对依赖做 gadget 黑名单（commons-collections、commons-beanutils 等危险版本），启用 RASP/序列化白名单，减少可作为 gadget 的类暴露。
- 代码审计方：把常用 gadget 条件模板化（Serializable∩Comparator、TemplatesImpl 引用等），在依赖升级时快速重扫候选类。
- 该技术本身是审计辅助，不直接构成攻击；风险在于它降低了发现可用 gadget 类的成本。
