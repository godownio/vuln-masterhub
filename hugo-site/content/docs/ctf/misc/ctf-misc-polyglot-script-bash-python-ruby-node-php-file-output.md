---
id: ctf-misc-polyglot-script-bash-python-ruby-node-php-file-output
title: 多运行时 polyglot 脚本：同一段文本在 bash/python3/ruby/node/php 下都等价于输出文件内容（echo + print(open()) + function 兼容定义）
type: scenario
domain: ctf
path: ctf/misc
technique: multilang-polyglot-script-cross-runtime-file-output
tags:
- ctf
- misc
- polyglot
- bash
- python
- ruby
- nodejs
- php
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:38:11+08:00'
  notes: 已对照原文核对：php 不加 <?php 原样输出、python3/ruby print(open().read())、node 的 print/open/exit 兼容 stub + readFileSync/console.log、bash echo cat food（food 内容=cat food）与最终整合脚本均与原文一致；卡内无比赛名/题名/flag/赛事域名；domain=ctf 与 path 首段一致。dedup 无同链既有卡。
url: /docs/ctf/misc/ctf-misc-polyglot-script-bash-python-ruby-node-php-file-output/
draft: false
kb_aliases:
- 多语言 polyglot 脚本
- bash python ruby node php polyglot
- 多运行时 polyglot
- 跨解释器脚本
- polyglot 读文件
---

## 一句话结论

当关卡要求“给出能在多个解释器下运行、且 `xxx food` 的输出与 `cat food` 完全一致的文件/命令”时，可以构造一个多语言 polyglot 文本：php 只要不写 `<?php` 就原样输出文件；python3/ruby 用 `print(open('food').read())` 一行读文件；node 需要先兼容定义 `print`/`open`/`exit`（内部用 `require('fs').readFileSync` + `console.log`）；bash 用 `echo cat food;`（把 `food` 文件内容设为 `cat food`，则 echo 输出即等于 `cat food` 的输出）。再借“各语言对同一行的解析差异 + 适当 exit”把各行整合进同一个文件。

## 原理

- 多语言 polyglot 的基本手法：同一文件文本利用各语言语法/注释/解析规则的差异，让每个解释器只执行它“看得懂”的部分。
- 原文各运行时的读文件等价写法（目标：输出与 `cat food` 相同）：
  - php：文件不以 `<?php` 开头时 PHP 把全文件原样输出（天然等于 cat）。
  - python3 / ruby：`print(open('food').read());exit()`。
  - node：`fs=require('fs'); var data=fs.readFileSync('food','utf-8'); console.log(data);`，并把 `print` 定义成这段逻辑。
  - bash：`echo cat food;`（当 `food` 文件内容为 `cat food` 时，echo 输出等同 cat 输出）。
- 整合技巧（原文）：
  - `echo cat food;` 在 bash 下输出文件内容，在 ruby、node 下报错无输出；
  - `print(open('food').read());` ruby 运行 OK，node 报函数未定义 → 给 node 补 `function print(data){ ... }`、`function open(filename){return {read:function(){}}}`、`function exit(){}`（把 node 不认识的 open/exit 变成无害 stub，让独有的 fs 读取逻辑生效）；
  - 用行顺序与 `exit`（stub/真实）控制每个运行时只走到它该走的分支。
- 原文最终提交的脚本（答卷版用 `console.log(data)`，末尾保留换行）：

```text
echo cat food;
echo exit;
print(open('food').read());exit();
function print(data){
fs=require('fs');
var data=fs.readFileSync('food','utf-8');
console.log(data);
}
function open(filename){return {read:function(){}}}
function exit(){}
```

- 边界/不确定：原文只给出最终脚本和各语言逐行测试的现象，未逐步解释每行在 4 个运行时下的完整 stdout；`bash`/`ruby`/`node`/`php` 等命令名能否通过校验取决于关卡具体校验逻辑（diff -Z 比较输出）。

## 触发条件

- 关卡要求给出“命令名”或脚本，在 bash / python3 / ruby / node / php 等多个解释器下 `命令 food` 与 `cat food` 输出一致。
- 文件内容/文件名可控（如 `food` 内容由选手决定）。

## 利用步骤

1. 确认每个运行时下“输出文件内容”的等价写法（php 不加 `<?php`、py/ruby `print(open(...).read())`、node `fs.readFileSync+console.log`、bash `echo cat food;`）。
2. 把 `food` 的内容设为 `cat food`，使 `echo cat food` 与 `cat food` 输出相等。
3. 按解析差异拼接各行：bash 能执行的行给 bash；python/ruby 认的 `print(...)` 行给 py/ruby；node 补 `function print/open/exit` stub 与 `require('fs')`。
4. 在本地容器（如 `docker run ... bash -c "diff -Z <(cat food) <(yourCatName food)"`）逐语言验证，注意末尾换行（node 的 `console.log(data)` 与文件换行）。
5. 提交能通过的运行时命令名集合。

## PoC

逐语言单行验证片段（原文）：

```text
bash: echo cat food;
python3: print(open('food').read());
ruby: print(open('food').read());
node: fs=require('fs'); var data=fs.readFileSync('food','utf-8'); console.log(data);
php: 文件不加 <?php 前缀，原样输出
```

node 兼容 stub（原文）：

```javascript
function print(data){
fs=require('fs');
var data=fs.readFileSync('food','utf-8');
console.log(data);
}
function open(filename){return {read:function(){}}}
function exit(){}
```

## 变体与关联

- 多后端 polyglot 一致性题：[[ctf-web-multi-backend-polyglot-bigint-comment-blind-oracle]]；GIF/JS polyglot：[[web-generic-xss-gif-js-polyglot-width-comment-mime-mislabel]]。
- 变体：其它解释器（perl、awk、php -r）可加入；若要求“命令名本身是 cat-equivalent”，可利用 `echo`/`ls`/`tac`/`more`/`tail`/`head`/`uniq`/`paste`/`sort`/`printf`/`find`/`dir`/`fmt` 等在文件内容=命令名时输出文件名的命令。
- 关联：polyglot 文件结构在 file-upload/XSS/webshell 语境下同样常见。

## 检测与防御

- 关卡侧：对提交的命令名做白名单长度校验、对输出做逐字节比较并带返回码；不要依赖 `diff -Z`（忽略行尾空白会造成宽松）。
- 防御侧：多运行时 polyglot 本质是语言解析差异，不在安全边界内使用不可信脚本文本的执行。
