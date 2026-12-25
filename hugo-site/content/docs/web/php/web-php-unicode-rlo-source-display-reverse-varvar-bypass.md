---
id: web-php-unicode-rlo-source-display-reverse-varvar-bypass
title: PHP 源码插入 U+202E（RLO）双向覆盖符反转行显示：显示顺序与字节序相反，`$` 后紧跟 RLO 时变量名含控制符与原变量不同，配合 GET 变量变量覆盖过 `$$a !== $k1`
type: scenario
domain: web
path: web/php
technique: php-unicode-rlo-source-display-reverse-variable-variable-bypass
tags:
- web
- php
- unicode
- bidi
- rtl-override
- u-plus-202e
- source-obfuscation
- variable-variable
- type-juggling
- code-review
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:29:35+08:00'
  notes: 已对照原文核对：源码行确为 $+U+202E(E2 80 AE)+b=1; 后接 // 注释，bidi 渲染反向显示；PHP 变量名允许 0x80-0xff 字节，故为含控制符的独立变量、不覆盖 $b；原文最终 payload 未列 a/b，卡片已如实标注并说明按字节语义需补 a=b&b=2；无比赛名。
url: /docs/web/php/web-php-unicode-rlo-source-display-reverse-varvar-bypass/
draft: false
kb_aliases:
- PHP 源码 RLO 混淆
- U+202E 反转代码显示
- 源码双向控制符隐藏赋值
- 变量名含 RLO 控制符
- RTLO 源码 trick
- $$a 变量变量 严格比较绕过
---

## 一句话结论

PHP 源码中插入 Unicode 从右到左覆盖符 U+202E（RLO，UTF-8 字节 E2 80 AE）后，该行在浏览器/支持 bidi 的编辑器中渲染的顺序与真实字节顺序相反（例如含 RLO 的行 `$<RLO>b=1;//;"b"=a$;"2" = b` 会被反向渲染成 `$b = "2";$a="b";//;1=b`，而直接在普通终端/文本中看又像 `$b=1;//...` 的注释行）；PHP 按真实字节解析，`$` 后紧跟 RLO 时变量名是含 U+202E 的独立变量 `$<U+202E>b`（不等于 `$b`），该行并不会给 `$b` 赋值；再配合 `foreach ($_GET as $k => $v) $$k = $v` 这类变量变量覆盖，用请求直接写入 `$a`、`$b`、`$k1`，令 `$$a`（即 `$b`）严格等于 `$k1`，即可绕过 `if($$a !== $k1) die()`。

## 原理

- **RLO 的显示重排**：U+202E RIGHT-TO-LEFT OVERRIDE 强制其后的文本按从右到左方向渲染（UAX #9），直到段落结束（换行即另一段）。字节序列 `$` + U+202E + `b = "2";$a="b";//;1=b` 在 bidi 感知的渲染器里显示为 `$b=1;//;"b"=a$;"2" = b`；源文件里若写成 `$` + U+202E + `b=1;//;"b"=a$;"2" = b`，渲染结果则是 `$b = "2";$a="b";//;1=b`。同一行在"支持 bidi 的浏览器高亮源码"和"不处理 bidi 的终端/日志/复制文本"里看到的顺序不一致；用鼠标拖选文本时选区会顺着逻辑字节走，露出与视觉相反的顺序，据此可还原真实字节。
- **PHP 按字节词法解析**：PHP 变量名允许字节 `\x80-\xff`，RLO 的 UTF-8 编码 E2 80 AE 三个字节都属于变量名字符。因此 `$` 后紧跟 RLO 再跟 `b` 是一个名称含 U+202E 的变量（记作 `$<U+202E>b`），与普通 `$b` 是两个不同的变量；`$<U+202E>b=1;` 不会覆盖 `$b`，`//` 之后到行尾全部是注释。
- **与变量变量结合**：代码随后用 `if($$a !== $k1) die()` 做严格比较，而之前有 `foreach ($_GET as $lel => $hack) { $$lel = $hack; }` 把每个 GET 参数注册为同名变量。提交 `a=b`、`b=2`、`k1=2` 即可得到 `$a="b"`、`$b="2"`、`$k1="2"`；`$$a` 解引用为 `$b`，`"2" !== "2"` 为假，放行。注意 `!==` 是严格比较：`$k1` 来自 GET 是字符串，`$b` 也必须是字符串 `"2"`（不是整数 2）。
- **为什么容易看错**：只读浏览器渲染时，玩家会以为该行是 `$b="2";$a="b";`（从而以为不用传 `a`/`b`），或者只看非 bidi 的复制文本以为该行是 `$b=1;` 注释行（从而以为 `$b` 会被覆盖成 1）；两种误判都会导致 `$$a` 不等于 `$k1`。真实行为是"赋值落在一个含 RLO 的怪异变量上，`$b` 保持请求写入的值"。
- **原文一致性说明**：原文最终列出的请求只给了 `k1=2` 等参数，未显式写出 `a=b&b=2`；按上述字节语义，`$a`/`$b` 需由 GET 变量变量覆盖写入（或等价来源），复现时应按实际源码字节核对。

## 触发条件

- 目标 PHP 源码中被插入 U+202E（或其他 U+202A–U+202E、U+2066–U+2069 bidi 控制符），常用 highlight_file/show_source 回显源码并被浏览器 bidi 渲染，或由审阅者用支持 bidi 的编辑器查看。
- 代码中存在变量变量解引用（`$$a`、`${$x}`）以及请求到变量的覆盖入口（`foreach($_GET as $k=>$v) $$k=$v`、`extract`、`parse_str` 等），使 `$a`/`$b`/`$k1` 可由请求直接控制。
- 校验使用严格比较（`===`/`!==`）且参与比较的值之一是请求字符串（如 `$k1`），另一侧需为同名变量解引用结果。
- PHP 5/7/8 均成立（变量名含 `\x80-\xff` 字节是长期行为）。

## 利用步骤

1. 获取源码后不要只信渲染结果：用 `xxd`/Python `repr`/IDE 的不可见字符显示/`cat -A` 查看真实字节，定位 E2 80 AE（U+202E）等控制符。
2. 按字节顺序还原被反转渲染的行：判断 `$` 后面是否紧跟 RLO 字节——若是，该赋值目标是含控制符的独立变量名，不会覆盖同名 ASCII 变量；`//` 后为注释。
3. 找出变量变量覆盖入口（如 `foreach ($_GET as $lel => $hack) { $$lel = $hack; }`），确认 `$a`、`$b`、`$k1` 可由请求覆盖。
4. 构造请求 `a=b&b=2&k1=2`：`$a="b"`、`$b="2"`、`$k1="2"`，`$$a` 即 `$b`，严格等于 `$k1`，通过 `if($$a !== $k1)`。
5. 继续后续校验/利用点（如数组让内置函数返回 NULL 过 `===`、assert 双引号字符串插值执行代码等），并在日志/控制台核对服务端实际执行的变量值。

## PoC

原文最终给出的请求（其他参数按其弱类型绕过构造）：

```http
GET /?msg=data://text/plain,Hello%20Challenge!&key1=1337&k1=2&key2=000000000000000000000000000000000001337%EF%BC%84&cc[]=&bb=show_source('flag.php');// HTTP/1.1
Host: target
```

按字节语义需补充 `a=b&b=2`（原文最终 payload 未显式列出，见"原理"末条说明）：

```http
GET /?msg=data://text/plain,Hello%20Challenge!&a=b&b=2&k1=2&... HTTP/1.1
```

字节级示意（Python，`\u202e` 为 RLO）：

```python
s = "$" + "\u202e" + "b=1;//;\"b\"=a$;\"2\" = b"
print(s.encode("utf-8").hex())
# 24 e2 80 ae 62 3d 31 3b 2f 2f ...   ← $ 后紧跟 e2 80 ae，变量名含 U+202E
# bidi 渲染（RLO 之后反向）：$b = "2";$a="b";//;1=b
# PHP 实际执行：$<U+202E>b = 1;  其余为注释，$b 不被覆盖
```

## 变体与关联

- 变体：U+202D LRO、U+202A–U+202C 嵌入/弹出符、U+2066–U+2069 隔离符、零宽字符（U+200B–U+200F）与同形字符（全角/西里尔）都可造成"所见非所得"；控制符可放在变量名、参数名、字符串或注释中。
- 关联：[[web-php-unicode-bidi-hidden-get-parameter]]——bidi 控制符藏在 GET 参数名/比较值里，攻击者按真实码点百分号编码请求命中隐藏参数（另一类利用方向）。
- 关联：[[pentest-initial-access-rtl-override-filename-spoof]]——U+202E 伪装可执行文件扩展名。
- 关联：[[web-php-rce-extract-assert-missing-exit]]（变量覆盖 + assert 字符串求值）、[[ctf-web-extract-get-php-input-variable-variable-flag-read]]（extract($_GET) 变量覆盖）。
- 边界：终端/编辑器不支持 bidi 时 RLO 不可见但也不重排（直接看到的是乱序字节）；一律以 `xxd` 的字节序为准。

## 检测与防御

- 检测：源码、提交物、日志中对 Unicode 格式字符（Cf 类：U+202A–U+202E、U+2066–U+2069、U+200B–U+200F、U+FEFF）扫描告警；CI 对标识符/字符串中的非 ASCII 控制符直接拒绝；代码审阅时用 `xxd`/`cat -A`/IDE 不可见字符显示。
- 防御：变量/函数标识符只允许 ASCII；禁止用请求参数名做变量变量（`$$k`）或 `extract` 覆盖局部变量；`highlight_file` 回显源码时对控制符做转义/替换后再输出；鉴权/校验用显式取参与严格类型比较。
- 审计要点：看到"赋值后紧跟 `//` 注释"的可疑行、或渲染结果与字节不一致的行时，先按字节还原再判断变量名。
