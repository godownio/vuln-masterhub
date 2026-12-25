---
id: web-nodejs-ssti-pug-hash-wrap-alnum-dot-process-env-leak
title: 'Pug 模板 #{ } 包裹 + 仅允许字母数字点的过滤：点分标识符注入 #{this} 得 global、#{process.env.*} 读环境变量（无引号括号不能直接 RCE）'
type: scenario
domain: web
path: web/nodejs/ssti
technique: pug-ssti-hash-wrap-alnum-dot-process-env
tags:
- web
- nodejs
- ssti
- pug
- template-injection
- process-env
- information-disclosure
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:02:10+08:00'
  notes: '已对照原文对应源码片段与截图 05/06/07/08 核对：checkPUG 过滤（仅字母数字点 + 禁 global/require 子串）、body 用 #{...} 包裹、写 users/<md5(uid)>/<uid>.pug、渲染需本机访问、注入 this 得 [object global]（截图 05）、process.env.FLAGFILENAME 输出 uuid.txt（截图 06）、process.env.PWD 输出应用工作目录（截图 07）均与原文一致；卡内未抄具体环境变量值与 flag 文件名；“仅字母数字点时无法直接 RCE”为对过滤字符集的正确推论。卡内无比赛名/题目名/作者名/来源 URL/文章 ID/靶机 IP；domain=web 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，related 的 pug 模板上传 constructor RCE 与原型链污染卡非同链。'
url: /docs/web/nodejs/ssti/web-nodejs-ssti-pug-hash-wrap-alnum-dot-process-env-leak/
draft: false
kb_aliases:
- Pug 模板
- 仅字母数字点 SSTI
- process.env 读环境变量
- this 得到 global 对象
- 点分标识符模板注入
---

## 一句话结论

当服务端把用户提交的模板片段用 `` `#{${输入}}` `` 包起来再写进 `.pug` 文件渲染、而过滤只放行 `^[a-zA-Z0-9.]*$`（并禁掉 `global`/`require` 子串）时，注入被限制成“单个点分标识符表达式”：填 `this` 会渲染出 `[object global]`（确认触达全局），填 `process.env.<变量名>` 就能把环境变量（如 flag 文件名）直接渲染出来；由于不允许括号、引号、下划线等字符，一般无法构造函数调用，只能做点分属性链读取。

## 原理

- **`#{ }` 包裹等于表达式注入**：服务端代码把用户内容拼成 `` const body = `#{${upug}}` ``，再 `fs.writeFileSync(path.resolve(VIEWS_PATH, `${uid}.pug`), body)` 落盘，随后 Pug 渲染该模板。Pug 的 `#{expr}` 会对 expr 求值并把结果转字符串插入输出——用户控制的 expr 直接变成模板表达式。原文过滤为：`fileterKeys = ['global','require']`，`/^[a-zA-z0-9\.]*$/g.test(upug)` 且 `!fileterKeys.some(t => upug.toLowerCase().includes(t))`：只允许字母、数字、点，不放行 `_`、`$`、引号、括号、空格、`=` 等，且含 `global`/`require` 子串即拒。
- **字母数字点能写出什么**：Pug 模板被编译成 JavaScript 函数，标识符解析沿作用域链落到 Node 全局对象。`this` 是合法标识符——提交后渲染出 `[object global]`，即证明表达式已执行且全局可达；`process` 挂在全局上，`process.env.FLAGFILENAME`、`process.env.PWD` 等点分链只含字母数字点，能通过正则且不命中被禁子串。被禁的 `global` 可以用 `process`/`this` 的等价路径绕过（读环境变量不需要 `global` 这个字样）。
- **能力边界（为什么不是 RCE）**：调用 `Function(...)`、`require(...)`、`constructor.constructor(...)` 都需要括号或引号（不在字符集内），`require`/`global` 字样也被黑名单拦；所以该过滤下可做的只是“读全局上能用点号走到的属性/环境变量”，不能直接执行任意代码。
- **结果可见性**：渲染结果只在本机可访问的渲染/截图端点暴露（见关联卡）；原文还发现渲染值被 HTML 上下文解释后截图看不到时，可用截图端点的 `view-source:` 让浏览器按源码文本呈现，再读源码文件。

## 触发条件

- Node.js + Pug 应用，存在“用户输入被拼进模板（`#{...}`）后写 `.pug` 渲染”的功能。
- 输入过滤是字符白名单（如仅 `[a-zA-Z0-9.]`）加关键词黑名单（如 `global`/`require`），不允许括号、引号等可构造调用的字符。
- 可反复提交模板片段并触发渲染，且能看到渲染输出（回显或同题的本机渲染/截图端点）。
- Pug 渲染上下文可沿作用域链触达 Node 全局（默认 `pug.renderFile` 编译出的 JS 函数即如此）。

## 利用步骤

1. 审源码：定位把输入拼成 `` `#{${upug}}` `` 写 `.pug` 的位置与过滤正则，确认只有字母数字点、禁 `global`/`require`。
2. 提交 `this` 并触发渲染，页面出现 `[object global]`，确认表达式已执行且全局可达。
3. 提交 `process.env.<变量名>`（原文用 `process.env.FLAGFILENAME`）渲染出环境变量——拿到 flag 文件名。
4. 用 `process.env.PWD` 探工作目录；若渲染被 HTML 干扰看不到，改走截图端点的 `view-source:` 读页面源码/读配置文件（同题的 SSRF 卡）。
5. 继续用点分链读 `process.env.*` 等全局属性，为下一步 file:// 读配置/flag 提供路径。

## PoC

```text
upug = this
  -> #{this} 渲染为 [object global]

upug = process.env.FLAGFILENAME
  -> 渲染出 flag 文件名（形如 <uuid>.txt）

upug = process.env.PWD
  -> 渲染出工作目录 /home/pptruser/app/<app>
```

说明：过滤为 `^[a-zA-Z0-9.]*$` 且拒绝含 `global`、`require` 的输入；以上 payload 都只含字母、数字、点，可直接通过。原文未给出完整响应，仅给截图与步骤。

## 变体与关联

- 若字符集放行引号/括号或黑名单没禁 `constructor`，可升级为 Pug SSTI RCE（`[]['constructor']` 构造 Function 等），见 [[web-nodejs-ssti-pug-template-upload-function-constructor-rce]]。
- 同题用来查看渲染结果/读源码的截图 SSRF（`includes` 空 host 绕过、`view-source:`、`Range` 头）见 [[web-generic-ssrf-puppeteer-screenshot-host-includes-empty-file-view-source-range]]。
- 变体：模板用 `=` / `!{}` 等其它输出语法时，注入只需换成对应表达式语法；若输入被 HTML 转义再插入模板，则需先绕过转义再进表达式。
- 边界：只允许字母数字点时无法 `[]['constructor']`、无法 `require`、无法拼字符串；能否读到目标取决于 `process`/`this` 是否在作用域链上（默认 Pug 模板可达）。

## 检测与防御

- 检测：请求参数出现 `process.env`、`this`、过长的点分标识符；模板目录里出现非 `#{原样}` 之外的表达式内容；响应回显 `[object global]` 或环境变量值。
- 防御：不要用字符串拼接生成模板；把用户输入当数据而不是模板表达式（模板预编译 + 变量注入）；渲染时用受限 `locals` 或 `vm` 沙箱，阻断对 `process`/全局的访问；flag 等敏感值不要放环境变量。
- 字符白名单/关键词黑名单不是安全边界：字母数字点就足以读取 `process.env` 等全局属性。
