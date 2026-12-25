---
id: code-analysis-reverse-obfuscation-enphp-globals-string-table-ast-restore
title: enphp 混淆还原：PHP-Parser 提取 $GLOBALS 乱码字符串表并按 ArrayDimFetch 节点批量替换回字符串与函数名
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: enphp-globals-string-table-ast-restore
tags:
- php
- obfuscation
- deobfuscation
- enphp
- php-parser
- ast
- globals
- string-table
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V990
  verified_at: '2026-11-21T16:38:53+08:00'
  notes: 已对照原文全文与全部16张截图核对：$GLOBALS乱码字符串表、explode分隔符加拼接串取表（原文 ast[2] 的 args 取值）、ArrayDimFetch 节点替换为 String_、FuncCall name 由 String_ 还原为 Name、AssignRef 局部别名处理与删除、token_get_all 重命名乱码变量，均与原文代码及图08-16一致；gzencode/gzinflate 与全局名不一定是 GLOBALS 的变体说明与原文注一致。原文未给版本，未设 affected_versions 正确。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-enphp-globals-string-table-ast-restore/
draft: false
kb_aliases:
- enphp 解密
- enphp 还原
- enphp 混淆去除
- $GLOBALS 乱码数组还原
- PHP-Parser 去混淆
- AST 替换字符串表
---

## 一句话结论

enphp 混淆会把源码中的字符串常量、函数名等全部搬进一个以乱码命名的超全局数组，并以 `$GLOBALS[乱码][索引]` 的形式引用；用 PHP-Parser 解析出 AST 后，从初始化该数组的 `explode`/拼接表达式中取出“分隔符 + 拼接字符串”，还原出索引到字符串的映射表，再写一个 NodeVisitor 把每个 `ArrayDimFetch($GLOBALS[乱码][N])` 节点替换为对应字符串字面量，即可批量还原可读源码。

## 原理

- **字符串表集中化**：enphp 生成代码时把用到的字面量与函数名收集到一张表，序列化成一个长字符串，再用 `explode(分隔符, 字符串)` 在运行时展开成数组赋给一个乱码超全局变量；原位置的字符串被替换成按索引取值，函数名则被替换成 `$GLOBALS[乱码][N](...)`，因此代码里看不到明文。
- **表在文件内、索引是常量**：数组内容、分隔符、索引都写在样本中，不依赖外部密钥；混淆只改变“名字与字符串的存放位置”，不改变语义，因此可静态还原。
- **为什么用 AST 而不是正则**：`$GLOBALS[乱码][0x13]` 这类表达式在源码中形态固定但标识符乱码、索引有十进制/十六进制混用，还出现在参数、数组键、函数调用名等多种上下文；AST 节点类型（`Expr\ArrayDimFetch` 嵌套 `Expr\Variable` + `Expr\ConstFetch` + `Scalar\LNumber`）能精确识别，替换后由 PrettyPrinter 统一重排。
- **函数名还原**：enphp 会把 `highlight_file(__FILE__)` 写成 `('highlight_file')(__FILE__)` 或 `$GLOBALS[乱码][N](__FILE__)`，即 `FuncCall` 的 `name` 是 `Scalar\String_`；把这个 name 节点换成 `Node\Name` 即恢复普通函数调用。
- **局部变量引用**：enphp 还生成 `$x = &$GLOBALS[乱码][N];` 的引用别名，之后用 `$x[0x..]` 取串；处理时记录该别名并在后续 `$x[index]` 处同样按表替换，同时删除引用赋值语句。
- **加密等级差异**：部分等级下拼接字符串本身被 `gzencode`/`gzinflate` 压缩，需要先解压再 `explode`；全局变量名也不一定是 `GLOBALS`，可能是 `_SERVER`、`_GET` 等，需要按样本实际名字匹配。

## 触发条件

- 拿到 enphp（enphp.djunny.com / djunny/enphp）混淆后的 PHP 文件：大量 `$GLOBALS{乱码}[num]` 或 `$GLOBALS[乱码][0x..]`、函数调用名为括号包裹的字符串。
- 能读到初始化该全局数组的表达式（`explode`/`implode`/字符串拼接），从而重建索引表。
- 分析环境有 PHP + composer 安装 `nikic/php-parser`；样本仅做静态解析，不执行。
- 若混淆等级高到“字符串表被加密且密钥不在文件内”，需要先逆出解密函数。

## 利用步骤

1. **解析 AST**：`(new ParserFactory)->create(ParserFactory::PREFER_PHP7)->parse($code)`，必要时用 `NodeDumper`/`php-parse` 观察结构。
2. **定位字符串表**：在 AST 中找 `explode(分隔符, 拼接字符串)` 调用（或形如 `$GLOBALS[乱码] = explode(...)` 的赋值），取两个字符串参数；`explode($split, $all)` 得到 `$str_arr`，即索引表。原文样本在 `$ast[2]` 的赋值表达式中直接取 `args[0]->value->value` 与 `args[1]->value->value`。
3. **替换字符串引用**：遍历 AST，凡 `Expr\ArrayDimFetch` 满足“`var` 是 `ArrayDimFetch`、其 `var` 是名为约定全局名的 `Variable`、其 `dim` 是 `ConstFetch(Name=乱码)`、外层 `dim` 是 `Scalar\LNumber`”，返回 `Scalar\String_($str_arr[$node->dim->value])`。
4. **恢复函数调用**：`FuncCall`/`StaticCall`/`MethodCall` 的 `name` 为 `Scalar\String_` 时，替换为 `Node\Name($node->name->value)`。
5. **处理局部变量别名**：识别 `$local = &$GLOBALS[乱码][...]` 语句，记录 `$local` 名并删除该语句；后续 `$local[N]` 同样替换为 `$str_arr[N]`。
6. **重命名剩余乱码变量**：PrettyPrinter 输出后，用 `token_get_all` 把仍为非 `[a-zA-Z0-9_]` 的变量名替换为 `$v0, $v1...`；最后用 `PrettyPrinter\Standard->prettyPrintFile()` 输出。
7. **清理**：删除不再被引用的全局数组初始化与无用常量，得到接近原始的可读源码。

## PoC

最小 visitor 片段（PHP + nikic/php-parser）：

```php
class RestoreVisitor extends NodeVisitorAbstract {
    public $gname; public $table; public $local;
    public function leaveNode(Node $node) {
        // $GLOBALS[乱码][N] -> "字符串"
        if ($node instanceof Node\Expr\ArrayDimFetch
            && $node->var instanceof Node\Expr\ArrayDimFetch
            && $node->var->var instanceof Node\Expr\Variable
            && $node->var->var->name === $this->gname
            && $node->dim instanceof Node\Scalar\LNumber) {
            return new Node\Scalar\String_($this->table[$node->dim->value]);
        }
        // ('func')(...) -> func(...)
        if (($node instanceof Node\Expr\FuncCall || $node instanceof Node\Expr\StaticCall
             || $node instanceof Node\Expr\MethodCall)
            && $node->name instanceof Node\Scalar\String_) {
            $node->name = new Node\Name($node->name->value);
        }
        return null;
    }
}
// $split = <分隔符字符串>; $all = <拼接字符串>; $table = explode($split, $all);
```

还原流程：`parse → visitor.traverse → PrettyPrinter → token_get_all 重命名 → 清理`。

## 变体与关联

- 变体：高等级下字符串表先 `gzinflate`/`gzencode` 压缩，需先解压再分列；全局变量名可能为 `_SERVER`/`_GET` 等，按样本实际名字改匹配条件。
- 关联：[[web-php-rce-behinder-strrev-enphp-encoder-scanner-bypass]]（enphp 被用于 webshell 免杀的另一面）、[[code-analysis-reverse-obfuscation-jsjiami-v6-string-array-switch-order-extraction]]（JS 混淆同类字符串数组抽取思路）、[[code-analysis-reverse-obfuscation-php-eval-chr-shift-custom-decoder]]（PHP 自定义解码函数变种）。
- 边界：字符串表被外部密钥加密、或混淆器换成运行时动态生成的索引映射时，静态替换需要先逆出生成算法。

## 检测与防御

- 检测：源码中出现 `$GLOBALS{...}`/`$GLOBALS[...]` 搭配非 ASCII 标识符、函数名被写成字符串再调用、`explode` 展开长拼接串等特征可做静态规则/相似度告警。
- 防御：混淆不构成安全边界，按可疑样本隔离分析；Web 目录禁止写入/执行；对上传与模板目录监控自解密式 PHP。
