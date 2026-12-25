---
id: code-analysis-sast-php-ast-node-sequence-tfidf-ml-webshell-detection
title: 机器学习 PHP Webshell 检测：PHP-Parser 取 AST 节点类名/参数语义序列，修复短标签 <? 片段再解析，TF-IDF + 随机森林/XGBoost/MLP 二分类
type: scenario
domain: code-analysis
path: code-analysis/static/sast
technique: php-webshell-ast-node-sequence-tfidf-ml-classification
tags:
- webshell
- php
- ast
- php-parser
- tfidf
- random-forest
- xgboost
- mlp
- machine-learning
- detection
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:52:19+08:00'
  notes: 已对照原文及 7 张截图逐张核对：01 PHP-Parser 打印 $data = eval('111') 的 AST（Expression\Stmt→Expr\Assign→Variable/Eval_→Scalar\String_）；02 VLD opcode（CONCAT/FETCH_R/FETCH_DIM_R/INIT_DYNAMIC_CALL/FETCH_FUNC_ARG/FETCH_DIM_FUNC_ARG/SEND_VAR_EX/DO_FCALL）；03 ast.php 节点类名序列；04 bianli() 源码（ReflectionClass 取类名、String_ 含 <?php 与 ; 时重建 <?php...?> 交 ast_str.php、跳过 InlineHTML），卡片 PoC 与图一致；05 PHP-WEBSHELL 12 个仓库目录；06 whitecode 12 个 CMS 目录；07 RF metrics accuracy 0.991066870852、confusion [[2897,12],[23,986]]、precision 0.987975951904、recall 0.977205153617、f1 0.982561036373。原文『2563 黑 / 7230 白』一致。已修正卡片一处：原写『漏报 12、误报 23』按混淆矩阵与 precision/recall（正类=黑样本，TP=986, FP=12, FN=23）应为误报 12、漏报 23，已改为 TP 986/FP 12/FN 23。无 sources 字段；path code-analysis/static/sast 与 domain 合法；卡片无比赛名。dedup 非自身 top 为 JSP/JSPX AST webshell 检测卡（related，cos 0.897，不同语言/工具链），其余 new，无同链；dup-scan 无涉及 pair。
url: /docs/code-analysis/static/sast/code-analysis-sast-php-ast-node-sequence-tfidf-ml-webshell-detection/
draft: false
kb_aliases:
- PHP AST webshell 检测
- PHP-Parser webshell 分类
- AST 节点序列 webshell
- PHP 抽象语法树 webshell 机器学习
- opcode 之外的 AST 特征
---

## 一句话结论

PHP webshell 与正常 PHP 代码在语法结构上可区分：用 PHP-Parser 把源码解析成 AST，递归收集节点类名（如 `PhpParser\Node\Expr\Eval_`、`FuncCall`、`Variable`、`String_`）并对 `<?` 短标签/RCDATA 字符串做递归再解析，得到 AST 节点序列后用 TF-IDF 构词袋，训练随机森林 / XGBoost / MLP 二分类器；原文随机森林准确率 99.10%（混淆矩阵 [[2897,12],[23,986]]，precision 98.80%、recall 97.72%、F1 98.26%）。

## 原理

- **AST 为什么能分辨 webshell**：AST 是代码的另一种结构表示，父节点是语法结构、子节点是语法类型/语义参数。一句话木马/小马/大马的“取参数→执行”结构单一，与大段展示逻辑的正常页面在节点类型分布上差异明显；节点序列对混淆/变形（改变量名、字符串拼接方式）比字符串特征更鲁棒。
- **PHP-Parser 取特征**：用 nikic/PHP-Parser 把 `<?php ...` 解析为 AST；遍历对象节点时用 `ReflectionClass($value)->getName()` 取节点类名输出为 token（如 `Expression`、`Assign`、`Variable`、`Eval_`、`FuncCall`、`BinaryOp\Concat`、`ArrayDimFetch`、`Scalar\String_` 等）。这与 opcode 序列（VLD 输出 `FETCH_R`/`CONCAT`/`INIT_DYNAMIC_CALL`/`DO_FCALL` 等）反映同类结构、语义特征，但 AST 跨语言通用性更好。
- **短标签与嵌套 PHP 的数据清洗**：PHP-Parser 对 `<?` 短开标签识别不了，会退化成 `InlineHTML` 字符串；且 `eval('...')`/`file_put_contents` 的参数里可能嵌着另一段 PHP 代码（被解析成 `String_` 纯字符串）。处理规则（图中 `bianli()`）：当节点是 `PhpParser\Node\Scalar\String_` 且值同时含 `<\?(php)?` 与 `;` 时，剥离 `<?php`/`?>` 后包成 `<?php ... ?>` 交给另一个脚本 `ast_str.php` 重新解析，把内部 AST 节点并入特征；其余非 `InlineHTML` 节点名直接输出。
- **向量化与模型**：收集到的节点名序列交给 TF-IDF 构词袋；随机森林、XGBoost、MLP 各训练调参，横向比较，原文随机森林/XGBoost/MLP 表现较好。
- **数据集偏差**：黑样本 2563（GitHub 多仓库 webshell 合集：401、bartblaze、blackarch、dama、lcatro、mattiasgeniar、phpshellxyz、tdifg、tennc、xiaoma、xorro、ysrc 等）；白样本 7230（appcms/CI/DedeCMS/mybloggie/opencart/openconf/phpcms/phpMyAdmin/smarty/ThinkPHP/webid/wordpress 等）。只用现代框架 CMS 时白样本特征维度与黑样本偏差大、测试不理想，加入老版本、贴近原生 PHP 的 CMS 才能提升泛化。
- **传统方法对比**：统计学（neopi 熵值/重合指数/最长字符串/压缩比）只对大马/加密马有效，小马与一句话特征不明显；opcode 词袋泛化能力有限。

## 触发条件

- 需要有（或自建）PHP webshell 黑样本与正常 PHP 代码白样本（原文 2563 黑 / 7230 白）；
- 待检测文件为 PHP 源码（短标签 `<?` 需先经清洗/重写）；
- 训练环境：PHP + PHP-Parser 提取特征，Python/ sklearn 类库训练 TF-IDF + RF/XGB/MLP。

## 利用步骤

1. 收集黑样本（webshell 仓库合集）与白样本（新旧 CMS，包含无框架原生 PHP 代码）。
2. 写特征脚本：`php ast.php <file>` 用 PHP-Parser 解析，`bianli($nodes)` 递归输出 AST 节点类名；对 `String_` 里含 `<\?(php)?` 和 `;` 的嵌套 PHP 片段重建 `<?php ...?>` 后再解析（`ast_str.php`）。
3. 对所有样本输出 token 序列，切分训练/测试集。
4. TF-IDF 向量化后训练随机森林 / XGBoost / MLP 并调参。
5. 用 accuracy/precision/recall/F1 与混淆矩阵评估（原文 RF：acc 0.9911，混淆矩阵 [[2897,12],[23,986]] 以黑样本为正类：TP 986、FP 12（误报）、FN 23（漏报））。

## PoC

核心特征提取函数（改自原文图中 `bianli()`）：

```php
function bianli($nodes) {
    foreach ($nodes as $value) {
        if (gettype($value) == 'object') {
            $z = new ReflectionClass($value);
            if ($z->getName() == 'PhpParser\Node\Scalar\String_'
                && preg_match('/<\?(php)?/', $value->value)
                && preg_match('/;/', $value->value)) {
                echo $z->getName(), ' ';
                $data = '<?php ' . preg_replace('/<\?(php)?|\?>/', '', $value->value) . ' ?>';
                system('php ast_str.php "' . $data . '"'); // 递归解析嵌套 PHP
            } elseif ($z->getName() != 'PhpParser\Node\Stmt\InlineHTML') {
                echo $z->getName(), ' ';
            }
            bianli($value);
        } elseif (is_array($value)) {
            bianli($value);
        }
    }
}
```

## 变体与关联

- 关联：[[code-analysis-sast-jsp-jspx-ast-token-tfidf-ml-webshell-detection]]（同思路的 JSP/JSPX 版本：JspC 离线编译成 Java + JavaParser AST + CountVectorizer/TF-IDF + XGBoost/RF/MLP）。
- 变体：用 VLD opcode 序列（`php -dvld.active=1`）建词袋训练（兜哥路线）；统计学 neopi 特征（仅对大马/加密马有效）。
- 边界：样本量级 2000 级时 95%+ 的成功率“看看就好”，落地要考虑 webshell 变种与样本积累；白样本分布会显著影响泛化。

## 检测与防御

- 可用作静态扫描/上传检测的离线分类器：AST 特征 + TF-IDF + RF/XGB；
- 注意样本清洗（短标签、嵌套字符串内 PHP）与白样本代表性，否则漏报/误报会偏高；
- 该法检测“文件内容”，与流量侧（opcode/日志）检测互补；上线前需持续扩充变种样本并定期重训。
