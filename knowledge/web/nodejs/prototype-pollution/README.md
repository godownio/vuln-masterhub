# 原型链污染

## 这层是什么

原型链污染的形成、利用与 RCE 链。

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
| [blade 模板引擎 AST Injection：parse_attributes 的 for...in 枚举原型属性，污染 name/value/code 后 codegen 把 code 拼进生成代码 RCE](web-nodejs-prototype-pollution-blade-attribute-ast-injection-rce.md) | verified | high | 2026-11-13 |
| [clone 前字段黑名单被原型污染绕过：__proto__.host 在合并后经原型链读取，接管 MySQL 连接地址读服务器文件](web-nodejs-prototype-pollution-clone-blacklist-host-config-injection.md) | verified | high | 2026-12-14 |
| [deepMerge 写入原型链既有属性的子键：绕过 __proto__/constructor/prototype 过滤的替代污染路径](web-nodejs-prototype-pollution-inherited-property-subkey.md) | verified | high | 2026-11-05 |
| [EJS destructuredLocals 原型污染注入：数组元素拼进模板函数体，闭合赋值语句执行 child_process](web-nodejs-prototype-pollution-ejs-destructuredlocals-rce.md) | verified | high | 2026-11-12 |
| [EJS localsName 原型污染注入：with 条件表达式与 Function 形参双处拼接入模板代码](web-nodejs-prototype-pollution-ejs-localsname-with-rce.md) | verified | high | 2026-11-12 |
| [EJS outputFunctionName 原型污染注入：拼接进模板函数体，语句逃逸执行 child_process](web-nodejs-prototype-pollution-ejs-outputfunctionname-rce.md) | verified | high | 2026-11-11 |
| [Express body-parser 原型污染：ping[__proto__][ip] 写入继承属性，绕过 Object.keys 校验后拼入 shell 命令](web-nodejs-prototype-pollution-qs-inherited-ip-validation-bypass-command-injection.md) | verified | high | 2026-11-16 |
| [express-validator 6.6.0 + lodash<4.17.17 原型链污染：sanitizer 用 _.set 写回 req[body]，畸形键 `[""].__proto__["x"]` 绕过同名键阻断并用嵌套对象控制写入值](web-nodejs-prototype-pollution-express-validator-sanitizer-lodash-set-path-bypass.md) | verified | high | 2026-11-20 |
| [Handlebars 原型污染 AST 注入：污染 Object.prototype.type/body 让字符串模板被当作 Program AST，NumberLiteral.value 拼入生成代码触发 RCE](web-nodejs-prototype-pollution-handlebars-ast-injection-type-body.md) | verified | high | 2026-11-17 |
| [hogan.js 原型链污染 RCE：污染 Object.prototype.delimiters 控制扫描分隔符、污染 indent 注入生成代码，键名尾随空格绕过 UNSAFE_KEYS 的 trim 检查](web-nodejs-prototype-pollution-hogan-delimiters-indent-rce.md) | verified | high | 2026-11-11 |
| [Jade 模板原型污染 RCE：污染 Object.prototype.self + line，让 Compiler.visit 把调试行号原样拼进 new Function](web-nodejs-prototype-pollution-jade-line-debugitem-rce.md) | verified | medium | 2026-11-12 |
| [JSON body 深合并原型链污染注入 Object.prototype.shellcode：后门把 {}.shellcode 交给 vm2 执行，链上 import() 逃逸 RCE](web-nodejs-prototype-pollution-json-clone-vm2-shellcode-backdoor.md) | verified | medium | 2026-11-08 |
| [JSON.parse 的 __proto__ 自有键经深拷贝 clone（getOwnPropertyNames + newObj[key]=…）替换克隆对象原型：绕过 Object.keys 字段黑名单注入被禁 country 属性，流入 execSync 单引号拼接命令注入](web-nodejs-prototype-pollution-clone-proto-blacklist-command-injection.md) | verified | high | 2026-12-20 |
| [lodash 原型链污染（CVE-2019-10744）+ EJS 3.1.6 escapeFunction 注入 RCE](web-nodejs-prototype-pollution-lodash-ejs-escapefunction-rce.md) | verified | high | 2026-11-06 |
| [lodash.template sourceURL 原型污染注入：换行逃出注释行，Function 构造器执行任意代码](web-nodejs-prototype-pollution-lodash-template-sourceurl-rce.md) | verified | high | 2026-11-11 |
| [merge 深合并原型链污染：对象字面量与 JSON.parse 的 __proto__ 差异](web-nodejs-prototype-pollution-merge-json-parse.md) | verified | high | 2026-11-05 |
| [n8n XML/GSuiteAdmin 节点参数原型污染（CVE-2026-33696）：工作流作者注入 __proto__ 并声称升级 RCE](web-nodejs-prototype-pollution-n8n-node-params-object-assign.md) | verified | medium | 2026-11-06 |
| [Node 原型链数字键污染穿透 require-in-the-middle 子进程补丁：args[pos] 继承取到 options，shell/argv0/env 注入 RCE](web-nodejs-proto-numeric-key-childprocess-options-injection-rce.md) | verified | high | 2026-12-13 |
| [npm 库原型链污染 sink 速查：undefsafe/merge/lodash 系列/safe-obj/safe-flat/jQuery/console.table 的触发函数与版本](web-nodejs-prototype-pollution-library-sinks.md) | verified | high | 2026-11-14 |
| [pug AST Injection：原型污染 Object.prototype.block 注入 Text 节点 + node.line 拼进 debug 代码，固定模板编译触发 RCE（blitzprop）](web-nodejs-prototype-pollution-pug-block-line-ast-injection-rce.md) | verified | high | 2026-11-13 |
| [set-value 原型链污染绕过属性查表校验：constructor.prototype 路径污染 Object.prototype，使 Admin[key] === password 恒等](web-nodejs-prototype-pollution-set-value-admin-property-check-bypass.md) | verified | medium | 2026-11-18 |
| [xml2js <= 0.4.23 标签名 __proto__ 原型污染（CVE-2023-0842）：解析结果原型被替换，hasOwnProperty 权限判断被绕过](web-nodejs-prototype-pollution-xml2js-tag-name-proto-ownproperty-bypass.md) | verified | high | 2026-11-14 |
| [xml2json 标签名注入 __proto__：KML 解析污染 Object.prototype 并改写未声明全局变量](web-nodejs-prototype-pollution-xml2json-tag-name-proto.md) | verified | high | 2026-11-06 |
| [原型污染使未定义鉴权字段继承真值：污染 Object.prototype.login/userid 绕过 session 登录校验](web-nodejs-prototype-pollution-inherited-auth-flag-bypass.md) | verified | high | 2026-12-14 |
| [原型污染到 Node 子进程代码执行：污染 NODE_OPTIONS=-r 让 spawn 的 node 预加载文件](web-nodejs-prototype-pollution-node-options-preload-rce.md) | verified | medium | 2026-11-06 |
| [原型污染控制未声明标识符，借 Function(query)(query) 执行任意代码](web-nodejs-prototype-pollution-undeclared-identifier-function-rce.md) | verified | high | 2026-11-05 |
| [原型链污染 child_process 选项到 RCE：argv0 承载代码经 /proc/self/cmdline 被 NODE_OPTIONS 预加载，shell=/proc/self/exe 维持启动](web-nodejs-prototype-pollution-child-process-options-argv0-cmdline-rce.md) | verified | high | 2026-12-13 |
| [原型链污染污染 JWT 密钥：deepMerge depth 绕过 → 伪造 admin token → 诊断接口执行](web-nodejs-prototype-pollution-deepmerge-depth-jwt-secret.md) | verified | high | 2026-11-06 |
| [原型链污染注入 NODE_OPTIONS=-r：node 子进程预加载 /flag，SyntaxError 回显泄露](web-nodejs-prototype-pollution-node-options-require-flag.md) | verified | high | 2026-11-06 |
| [原型链污染继承键被 for-in 枚举并入 exec：污染命令配置对象触发 RCE](web-nodejs-prototype-pollution-forin-inherited-command-exec.md) | verified | high | 2026-11-14 |
| [原型链污染过滤绕过：constructor.prototype、嵌套键、Unicode 转义与表单解析](web-nodejs-prototype-pollution-filter-bypass.md) | verified | high | 2026-11-05 |
| [应用自写二维下标赋值原型链污染：matrix[row][col]=data 且 row/col 可控，row='__proto__' 写 Array.prototype，所有数组实例继承 admintoken](web-nodejs-prototype-pollution-direct-nested-index-assignment-array-prototype.md) | verified | medium | 2026-12-20 |
| [点号路径 KV 接口污染 Object.prototype 后任意键查命令表：/execute 以用户键读取白名单对象命中继承属性即 execSync](web-nodejs-prototype-pollution-dotted-key-command-table-lookup-exec.md) | verified | high | 2026-12-13 |
| [请求体带 __proto__ 键使 class-validator 校验整体跳过：NestJS 在校验前 delete value.__proto__ 修复](web-nodejs-class-validator-proto-key-validation-skip.md) | verified | medium | 2026-12-14 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
