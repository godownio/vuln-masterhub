---
title: Node.js 模板注入
weight: 1
---

# Node.js 模板注入

## 这层是什么

EJS、Pug、Handlebars 等模板注入。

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
| [EJS CVE-2022-29078：Express 将 req.query 作为 render data 时 settings[view options][outputFunctionName] 浅拷贝注入实现 RCE](web-nodejs-ssti-ejs-cve-2022-29078-settings-view-options-rce/) | verified | high | 2026-11-14 |
| [EJS 上传/渲染双后缀检查绕过：文件名 .ejs 让 extname 返回空 + render 路径以分隔符结尾让 View 补 .ejs 渲染上传模板 RCE](web-nodejs-ssti-ejs-extname-empty-render-default-engine-rce/) | verified | high | 2026-11-08 |
| [EJS 模板 <%= %> 注入：公告板内容字段被服务端渲染导致 Node.js 任意命令执行](web-nodejs-ssti-ejs-announcement-content-rce/) | verified | high | 2026-11-06 |
| [Express PUT 任意文件写入 + res.render(templ) 模板名可控：上传 EJS 到 views 实现 RCE](web-nodejs-ssti-express-put-upload-res-render-template-name-rce/) | verified | high | 2026-11-07 |
| [Handlebars 4.1.2 模板沙箱逃逸：with helper 调函数 + __defineGetter__/__lookupGetter__ 绕过 propertyIsEnumerable 补丁取得 Function 构造器执行任意 JS](web-nodejs-ssti-handlebars-with-lookupgetter-function-constructor-escape/) | verified | high | 2026-12-14 |
| [Handlebars 模板注入 RCE：重写 Object.prototype.toString，让编译器追加的作用域对象参数变成 Function 构造器的函数体](web-nodejs-ssti-handlebars-tostring-overwrite-function-constructor-rce/) | verified | high | 2026-12-16 |
| [Handlebars 编译 AST 对象注入导致模板代码执行](web-nodejs-ssti-handlebars-ast-injection/) | verified | high | 2026-11-05 |
| [JWT 弱密钥伪造用户名触发 EJS 模板注入 RCE](web-nodejs-ssti-jwt-weak-secret-ejs-username-rce/) | verified | high | 2026-11-06 |
| [Nunjucks SSTI 沙箱逃逸：range/'string'.constructor 取 Function → global.process.mainModule.require('child_process')，字符串拼接+方括号+Unicode 绕 WAF](web-nodejs-ssti-nunjucks-sandbox-escape-constructor-childprocess/) | verified | high | 2026-11-14 |
| [Pug 模板 #{ } 包裹 + 仅允许字母数字点的过滤：点分标识符注入 #{this} 得 global、#{process.env.*} 读环境变量（无引号括号不能直接 RCE）](web-nodejs-ssti-pug-hash-wrap-alnum-dot-process-env-leak/) | verified | medium | 2026-12-19 |
| [Pug 模板注入：上传 .pug 模板后用 []['constructor'] 构造 Function 执行任意 JS](web-nodejs-ssti-pug-template-upload-function-constructor-rce/) | verified | medium | 2026-12-14 |
| [SQLPad <6.10.1 连接测试 Handlebars 模板注入：MySQL database 字段里的 process.mainModule.require 执行命令](web-nodejs-ssti-sqlpad-cve-2022-0944-connection-test-rce/) | verified | high | 2026-12-12 |
| [Squirrelly defaultFilter 选项可控导致模板编译代码注入（CVE-2021-32819）](web-nodejs-ssti-squirrelly-defaultfilter-code-injection/) | verified | medium | 2026-11-17 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
