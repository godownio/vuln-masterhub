---
id: code-analysis-dynamic-fuzzing-grammar-based-js-fuzzer-structured-input
title: 基于语法的 Fuzzing：对 JavaScript 等高度结构化输入，用文法规则（digit/operator/expr）合成语法正确且语义合理的测试用例，按语言规范扩到 JS 后产出 try/catch 包裹的随机内建调用
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: grammar-based-js-fuzzer-structured-input
tags:
- fuzzing
- grammar-based
- grammar
- javascript
- js-engine
- javascriptcore
- browser
- structured-input
- testcase-generation
- vuln-discovery
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-20T23:27:45+08:00'
  notes: 已对照原文与图1核对：digit/operator/expr 文法规则→按语言规范扩到 JS→try/catch 包裹的随机内建调用（图1第266-284行片段已按行照录）与原文一致，属可迁移的基于语法的 fuzzing 方法论；top 候选 Dharma 语法模糊器卡为具体目标落地，非同一链；未设 affected_versions（原文无版本表述）；卡内无作者/厂商/赛事名。未实测。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-grammar-based-js-fuzzer-structured-input/
draft: false
kb_aliases:
- 基于语法的 Fuzzing
- 语法模糊测试
- grammar-based fuzzing
- 文法规则生成测试用例
- 结构化输入 fuzzing
- JavaScript 语法 fuzzer
- 基于语法的 JS fuzzer
- 语法正确的测试用例生成
---

## 一句话结论

经典 fuzzing（比特位翻转、简单输入变异、测试用例拼接）对 JavaScript 这种高度结构化的解释型输入基本打不进去；改用基于语法的 fuzzing——由分析师手写一组构建数据的“规则”（`digit := 1 2 3 …`、`operator := + - * …`、`expr := digit operator digit`），让生成器按规则随机合成语法正确、语义合理的测试用例；把规则按语言规范（MDN）扩成 JS 语法后，就能批量产出类似图 1 那种用 `try { … } catch (e) {}` 包裹的随机内建对象/类型化数组/Intl 调用，喂给 JS 引擎（原文为 JavaScriptCore）找崩溃。

## 原理

- 经典 fuzzing 的三种手段（比特位翻转、简单输入变异、测试用例拼接）对高度结构化的上下文输入（如解释语言 JavaScript）通常无效：随机错字连语法都过不了，到不了真正的逻辑层。
- 基于语法的 fuzzing：用文法（formal grammar）合成“不仅语法正确并且语义合理”的测试用例。语法通常由分析师手动表示为一组“构建数据”的规则：
  - 终结符：`digit := 1 2 3 ...`、`operator := + - * ...`；
  - 用这些语言原语拼出更高级的结构：`expr := digit operator digit`；
  - 生成器按规则随机取词 → 输出 `1 + 1`、`1 * 2`、`3 - 2`、`2 + 3` ……
- 推广到 JavaScript：读语言规范（MDN 的 JavaScript 参考文档），把规范转换成相应的语法定义，即可生成合乎语法的有效 JavaScript 代码。
- 生成产物的形态（图 1，原文 266–284 行片段）：随机命名的全局变量（someTypedArray1、someObject1、someIntlNumberFormat1 等）、随机常量（-32760、+17064、11582、669014 与随机字符串），每条语句用 `try { … } catch (e) {}` 包裹（单条抛错不终止脚本），覆盖 TypedArray.reduce/filter、WeakSet/WeakMap 操作、DataView.getFloat64、Intl.NumberFormat/DateTimeFormat.supportedLocalesOf、Math.sinh、String.fromCodePoint、RegExp[Symbol.search] 等大量内建 API 组合。
- 定位：在收敛后的攻击面（JavaScriptCore runtime 约 7 万行）上做 fuzzing 成本低、覆盖快，但该层位置浅、被 fuzzing/源码审计多年，容易“撞车”且漏洞保质期短（原文观点）。

## 触发条件

- 目标输入高度结构化（解释型语言、脚本 API、文档格式等），简单字节变异难以深入。
- 需要快速覆盖大量语法组合与内建 API（原文目标为浏览器 JS 引擎 JavaScriptCore 的 runtime 层）。
- 能拿到或写出目标语言的语法（规范文档/语法文件），并能搭建生成器与可观察崩溃的运行环境。

## 利用步骤

1. 写最简语法：终结符（digit、operator 等）+ 组合规则（`expr := digit operator digit`），用生成器验证能随机产出 `1 + 1`、`1 * 2` 之类表达式。
2. 按 JavaScript 语言规范（MDN）把规则扩成 JS 语法：表达式、语句、内建对象/方法调用、参数类型与边界常量。
3. 生成器为每个随机变量/字面量取随机名与随机值；每条语句外包 `try { … } catch (e) {}`，避免单条抛错终止整个用例。
4. 用规则随机组合内建 API 调用（如 someTypedArray1.reduce(...)、someWeakSet1.add(...)、Intl.NumberFormat.supportedLocalesOf("fi-FI")、someDataView1.getFloat64(250, false) 等，见图 1）。
5. 把生成的 JS 喂给目标引擎（原文为 JavaScriptCore）跑，收集崩溃并按语法层归因（原文下篇续）。

## PoC

语法规则（原文数学表达式示例）：

```text
digit :=
    1
    2
    3
    ...

operator :=
    +
    -
    *
    ...

expr :=
    +digit+ +operator+ +digit+
```

生成器输出示意：

```text
1 + 1
1 * 2
3 - 2
2 + 3
```

原文基于语法的 JS fuzzer 生成的测试用例片段（图 1 节选，行 267–284，跨行的第 266 行略去）：

```javascript
try { someRegex1[Symbol.search]("WUtazcQunqxEnKAbPkeIfNoQnSpOwQULMUoDVf") } catch (e) { }
try { someSet1.entries() } catch (e) { }
try { someWeakSet1.delete(function() {}) } catch (e) { }
try { Object.getOwnPropertyNames(someWeakSet1) } catch (e) { }
try { someString1.hasOwnProperty("toString") } catch (e) { }
try { for (var element in someObject1) { try{ someObject1[element] = someObject1[element].concat(); } catch(e) { } } } catch (e) { }
try { someTypedArray1 = new Uint16Array(someArrayBuffer1, 114) } catch (e) { }
try { someIntlNumberFormat1.formatToParts(+17064) } catch (e) { }
try { Math.sinh(11582) } catch (e) { }
try { someWeakSet1.add(someTypedArray1) } catch (e) { }
try { someDataView1.getFloat64(250, false) } catch (e) { }
try { Intl.NumberFormat.supportedLocalesOf("fi-FI") } catch (e) { }
try { someArray1[0] = someRegex1.test(String.fromCodePoint(669014) + "prAmHEKKXgdQBgytdTnyQnd") } catch (e) { }
try { someWeakSet1.delete(someObject1) } catch (e) { }
try { Intl.DateTimeFormat.supportedLocalesOf("ar-LB-u-hc-h11-nu-beng") } catch (e) { }
try { Intl.NumberFormat.supportedLocalesOf("es-PA-u-nu-kali") } catch (e) { }
try { for(var index=0; index < 7; index++){ someArray1[index] = someArray1.entries(); } } catch (e) { }
try { for(var index=0; index < 8; index++){ someArray1[index] = someArray1.join("iRq"); } } catch (e) { }
```

## 变体与关联

- 工具化实现（同一思路的落地）：[[code-analysis-dynamic-fuzzing-dharma-grammar-pdf-js-api-foxit]]（Dharma `.dg` 语法文件 fuzz PDF 阅读器 JS API）、[[code-analysis-dynamic-fuzzing-peach-dns-protocol-pit-modeling]]（Peach 协议建模）、[[code-analysis-dynamic-fuzzing-boofuzz-primitive-generation-strategy-library]]（原语生成策略）。
- 前置步骤（范围收敛与选型）：[[code-analysis-vuln-discovery-browser-codebase-scope-reduction-jsc-runtime]]。
- 同目标的其它路线：[[code-analysis-cve-2019-8518-webkit-ftl-licm-getbyval-hoist-oob]]（WebKit FTL JIT 根因案例）。
- 变体：语法可从语言规范、API 文档（如 WebIDL）导出；生成器可加状态/上下文约束提高语义合理性；也可用于协议、文件格式等其它结构化输入。
- 边界：原文上篇只给出文法思路与数学表达式小例子，完整 JS 语法文件与 fuzzer 实现未在本文展开（下篇续）；语法 fuzzing 若无覆盖率反馈，仍需崩溃筛选与人工归因。

## 检测与防御

- 加固视角：解释器/JS 引擎面对的是“语法合法但组合随机”的输入，靠输入校验拦不住，只能靠引擎自身内存安全（及时打补丁、沙箱、进程隔离）兜底。
- 对防守方：把基于语法的 fuzzer 纳入厂商持续 fuzzing，可在漏洞流入野利用前发现崩溃；对长期被语法 fuzzing 覆盖的热点层，应预期问题多为深层/根因类，需要源码审查配合。
