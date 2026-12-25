---
id: code-analysis-sast-jsp-jspx-ast-token-tfidf-ml-webshell-detection
title: 机器学习 JSP/JSPX Webshell 检测：Tomcat JspC 离线把 jsp/jspx 编译成 java，JavaParser 取 AST 结构节点序列 + CountVectorizer(1-3gram)/TF-IDF 向量化，XGBoost/随机森林/MLP 二分类（632 黑 / 470 白，F1 ~0.98-0.988）
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: jsp-webshell-ast-token-tfidf-ml-classification
tags:
- webshell
- jsp
- jspx
- java
- ast
- javaparser
- jasper
- tfidf
- xgboost
- random-forest
- mlp
- machine-learning
- detection
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:17:12+08:00'
  notes: 已对照原文全文与 10 张图（含 06 分段）核对：Tomcat JspC 离线编译命令、JavaParser 3.14.8、CountVectorizer(1-3gram)+TfidfTransformer、632 黑/470 白、RF/XGB/MLP 指标（acc 0.9819/0.9841/0.9864，f1 0.9839/0.9860/0.988）与图片一致；原文为方法文无产品版本，affected_versions 留空正确。dedup 其余候选仅 related，非重复。
url: /docs/code-analysis/static/sast/code-analysis-sast-jsp-jspx-ast-token-tfidf-ml-webshell-detection/
draft: false
kb_aliases:
- JSP webshell 机器学习检测
- JSP AST 语法结构检测
- JspC 离线编译 JSP
- JavaParser AST 节点序列
- TF-IDF webshell 分类
- 语法结构特征 webshell
---

## 一句话结论

JSP/JSPX webshell 与正常 JSP 页面在语法结构上差别明显（马是"传参→执行命令"的单薄结构，正常页是大段展示逻辑），可以用机器学习做二分类：先用 Tomcat 的 Jasper `JspC` 把 web 目录里的 jsp/jspx 离线编译成 Java 源码，再用 JavaParser 解析为 AST、用 Visitor 收集"语法结构节点序列"（如 MethodCall/Comment 等节点类型，函数调用再取函数名），经 `CountVectorizer(ngram_range=(1,3))` + `TfidfTransformer` 向量化后，用 XGBoost / 随机森林 / MLP 在有监督数据集（黑 632、白 470）上训练，评测 F1 约 0.984–0.988。

## 原理

- **为什么 AST 结构能分辨 webshell**：正常 JSP 基本是页面展示，语法结构复杂；webshell 普遍是"取参数 → 执行命令"，转化为 AST 后结构单一。因此按出现过的语法节点序列做特征，能从结构上把两者分开（该思路在 PHP AST 检测里也成立）。
- **JSP 没有现成的 AST 工具**：JSP 不像 PHP 可直接执行，要经中间件编译才能运行（请求 → JSP → jsp parser → *.java (servlet) → 经 JSDK servlet 分析器编成 *.class → 执行）。关键一步就是得到编译后的 Java。
- **离线编译（不要起 Tomcat）**：用 Tomcat 里编译 JSP 的 `org.apache.jasper.JspC`：
  ```
  java -cp "apache-tomcat-8.5.35/lib/*:apache-tomcat-8.5.35/bin/*" \
       org.apache.jasper.JspC -webapp webroot -d webroot_java
  # 可能需要把 ant.jar 放进 lib 目录
  # -webapp 指定源目录，-d 指定编译输出目录
  ```
  该模块同样能编译 jspx（jspx 常被用来绕过只限 jsp 的上传/检测）→ 同一套流程可一起检测，产物如 `chopper_jsp.java`、`cmd_jsp.java`、`jspspy_jsp.java`。
- **AST 构建**：用 JavaParser（Maven 坐标 `com.github.javaparser:javaparser-core:3.14.8`）：
  ```
  CompilationUnit cu = StaticJavaParser.parse(new FileInputStream(file));
  cu.accept(new MethodVistor(), null);
  ```
  `MethodVistor` 类似语法节点访问器：函数调用是 MethodCall、注释是 Comment 等；遍历后得到全局"语法结构节点序列"。不是全取：部分节点进一步抽取（如函数调用还要取函数名），生成形如 `... FieldDeclaration getBytes String trim split String ExpressionStmt ArrayAccess ...` 的 token 流。
- **向量化**：`CountVectorizer(ngram_range=(1,3), decode_error="ignore", max_features=max_features, token_pattern=r'\b\w+\b', min_df=0, max_df=0.9)` 计数后接 `TfidfTransformer(smooth_idf=False)`，把每个文件的 AST token 序列变成一个定长矩阵行（TF 高且在其他文件少见的词/短语区分度高）。
- **数据集与模型**：黑样本 632 个（来自 GitHub 多个开源 webshell 仓库，如 joychou、tanjiti、tdifg、tennc、xl7dev、ysrc、yzddmr6 等目录），白样本 470 个（从开源 CMS 中搜 JSP 文件，数量受限）；分别打标做有监督训练，对比 XGBoost、随机森林、MLP，调参后取最优。
- **方法边界**：只能作为 JSP/JSPX webshell 检测的基本思路——AST 是结构层的，难以分析具体参数语义（`eval('1111')` 与 `eval(file_put_contents('shell.php','...'))` 在结构上相似），复杂/混淆马仍会被绕过，提高精度还需要做参数语义检测。

## 触发条件

- 需批量离线检测 jsp/jspx 文件是否为 webshell（不启动 Tomcat）。
- 具备 Tomcat 的 JspC 与依赖 jar（ant.jar 等）、JavaParser、scikit-learn（以及 xgboost）。
- 有带标签的黑白样本用于有监督训练（或直接用已训模型推理）。

## 利用步骤

1. 收集样本：黑样本从开源 webshell 仓库（按作者/仓库分目录）获取 jsp/jspx；白样本从开源 CMS 抽 JSP 文件；各打标。
2. 用 JspC 批量编译：`java -cp "tomcat/lib/*:tomcat/bin/*" org.apache.jasper.JspC -webapp <src> -d <out>`，得到每个 jsp/jspx 对应的 `*_jsp.java`。
3. JavaParser 对每个 Java 文件 `StaticJavaParser.parse` 并 `accept(visitor)`，收集 AST 节点类型 token 序列（函数调用等节点带上名字，形如 `getBytes String trim split String ExpressionStmt ArrayAccess ...`）。
4. `CountVectorizer(ngram_range=(1,3), max_features=..., max_df=0.9)` + `TfidfTransformer` 把 token 序列转为矩阵，拼接标签。
5. 训练 XGBoost / RandomForest / MLP 并调参比较；输出 accuracy/precision/recall/f1 与混淆矩阵。

## PoC

```python
CV = CountVectorizer(ngram_range=(1,3), decode_error="ignore", max_features=max_features,
                     token_pattern=r'\b\w+\b', min_df=0, max_df=0.9)
x = CV.fit_transform(x_all).toarray()
transformer = TfidfTransformer(smooth_idf=False)
x_tfidf = transformer.fit_transform(x)
x = x_tfidf.toarray()
```

```java
// AST 节点序列（节选）
CompilationUnit cu = StaticJavaParser.parse(in);
cu.accept(new MethodVistor(), null);
```

原文实测（632 黑 / 470 白，图内 metrics 数值）：

- 随机森林：accuracy 0.9819，precision 0.9919，recall 0.9761，f1 0.9839
- XGBoost：accuracy 0.9841，precision 0.988，recall 0.9841，f1 0.9860
- MLP：accuracy 0.9864，precision 0.9920，recall 0.9841，f1 0.988

## 变体与关联

- **同族 JSP 检测（语法/污点路线）**：[[code-analysis-sast-jsp-webshell-jasper-taint-reflection-string-emulation]]（Jasper 编译 + ASM `_jspService` 参数污点 + 字符串常量模拟还原反射）；本条是 AST 节点序列 + TF-IDF + 传统 ML，不依赖污点规则。
- **同族深度学习检测**：[[code-analysis-sast-deep-learning-bytecode-slice-bilstm-siamese]]（字节码切片 + word2vec + Bi-LSTM 孪生网络相似度）。
- **被绕过的另一面**：AI/LLM 驱动的 webshell 检测器也有提示注入绕过与结构盲区（如 [[ai-security-prompt-injection-ai-webshell-detector-comment-bypass]]、[[ai-security-prompt-injection-ai-webshell-detector-structural-blindspots]]）；AST 结构特征同样可被"把结构伪装成正常页面"的复杂马绕过（原文明确指出）。
- **JSP/JSPX**：jspx 常被用来绕过只拦 .jsp 的上传，JspC 同一模块可编 jspx，一并检测。

## 检测与防御

- **用法**：作为 JSP/JSPX 文件上传后的离线查杀分类器；与污点/语义规则（如参数→sink 追踪）互补，单靠 AST 结构特征误报/漏报都还在。
- **提升方向（原文指出）**：对参数语义的检测很有必要；可加长 ngram、引入函数名/常量特征、结合污点分析。
- **防守方注意**：样本量小（白样本尤其少）会导致泛化不足；结构特征对抗下，应把该模型作为初筛，配合人工复核/行为检测。
