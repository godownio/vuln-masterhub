---
id: web-nodejs-plugin-import-jsonrpc-require-js-hello-rce
title: Node.js 插件导入功能加载用户可控 JS 文件：上传或源码泄露定路径，JSON-RPC 导入后自动执行 hello 方法即任意代码执行
type: scenario
domain: web
path: web/nodejs
technique: nodejs-plugin-import-require-js-hello-rce
tags:
- web
- nodejs
- rce
- plugin
- require
- file-upload
- jsonrpc
- source-leak
- child_process
- docker
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:50:11+08:00'
  notes: 已对照原文对应 writeup 核对：上传黑名单（原文称文件名长度大于 500 可绕过，卡内注明为现象性绕过）、页面 GitHub 仓库链接→routes/upload.js 重命名规则、readme 导入插件、routes/jsonrpc.js 插件名可控且导入默认执行 hello、jsonrpc 写死凭据不可用转查历史 commit、execSync('env') 读 docker --link 环境变量定位 mysql 容器 IP、mysql2 连库查 flag、async/同步返回值坑均与原文一致；卡内 PoC 为通用化重写（占位 host/user 等）。卡内无比赛名/题目名/队伍名/作者名/来源 URL/文章 ID/靶机 IP/flag 值；domain=web 与 path 首段一致；原文未声明受影响版本，未填 affected_versions 正确；dedup duplicate 仅自身，related 的 eval/Function 代码注入与 Flowise 卡非同链。
url: /docs/web/nodejs/web-nodejs-plugin-import-jsonrpc-require-js-hello-rce/
draft: false
kb_aliases:
- Node.js 插件导入 RCE
- 插件名可控 require 加载 js
- jsonrpc 导入插件 hello 方法
- 上传 js 插件 任意代码执行
- 插件目录 动态 require 执行代码
- execSync env 找 docker mysql ip
---

## 一句话结论

Node.js 服务把「导入插件」暴露成接口（JSON-RPC）且插件名/文件名可由请求控制时：服务端按插件目录 `require` 用户可控的 `.js` 文件，再调用插件导出的约定方法（如 `hello`），等于把用户上传的 JS 当主进程代码执行——上传自写插件、按源码泄露里的重命名规则算出路径、导入触发 `hello()`，即可 `require('child_process').execSync` 任意命令或借内置 `mysql2` 连接 `--link` 注入的环境变量所指向的内网数据库。

## 原理

- **动态 `require` 即代码执行**：Node.js 的 `require(path)` 会把磁盘上的 `.js` 当 CommonJS 模块加载，顶层语句立即执行、导出对象交给调用方。插件系统如果按请求里的插件名拼路径（`path.join(pluginDir, name)`）再 `require`，并执行插件导出的默认方法（原文：导入的插件默认会执行一个 `hello` 方法），攻击者控制的就是「模块文件 + 被调用的导出函数」。
- **信息收集链**：原文在页面底部发现 GitHub 仓库链接 → 读 `routes/upload.js` 得到上传文件存放路径与重命名规则（决定导入时插件名/路径怎么填）→ 读 `readme` 知道有「导入插件」功能 → 读 `routes/jsonrpc.js` 发现导入插件的插件名可控、导入后自动执行 `hello` 方法。
- **认证凭据来自源码泄露**：`jsonrpc.js` 里写死的账号密码是无效/示例值，作者转而翻该文件的 **历史 commit** 找到可用用户名/口令登录——源码泄露类题目里「历史提交中的旧凭据」常比当前文件更有效。
- **上传黑名单**：上传接口做黑名单校验并回显文件名；原文称文件名长度大于 500 时可绕过（现象性绕过，具体实现未知）。
- **同样是主进程**：插件代码与 Web 服务同进程同权限，可直接 `require('child_process').execSync('env')` 读取 Docker `--link` 注入的环境变量拿到 mysql 容器 IP，再 `require('mysql2/promise')` 连库查 flag；`package.json` 已装依赖可直接用。
- **异步坑**：导入方调用 `hello()` 后立刻取返回值，若插件方法写成回调/Promise 未 await，回调还没跑完就返回空；插件方法应是同步函数或 `async/await`。

## 触发条件

- 服务端提供插件导入/加载接口（示例为 JSON-RPC），插件名（或路径）来自请求且认证后可调用；
- 可把 `.js` 文件写到服务器磁盘上可被 `require` 的目录，且路径可预测/可按源码规则计算（上传接口、任意写等）；
- 导入后服务端会调用插件约定方法（`hello` 等）并把返回值回显；
- 上传校验（黑名单）可被绕开，或上传本身就是允许的；
- 需先通过认证：凭据可能来自源码硬编码、历史 commit、弱口令等。

## 利用步骤

1. 信息收集：找源码泄露（GitHub/仓库链接等），读上传路由得落盘目录与重命名规则，读 readme 找「导入插件」特性，读 jsonrpc 路由确认插件名参数位置、约定方法名（`hello`）以及鉴权方式。
2. 用泄露的凭据登录：优先查相关文件的历史 commit、issue、分支里的旧账号口令。
3. 上传自定义 `.js` 插件（黑名单不拦时直接传；拦时按现场绕，如文件名超长、大小写、双扩展、尾空格、MIME 混淆等）；记下服务端返回的文件名/路径。
4. 按上传路由的规则算出插件名（相对插件目录的文件名/模块名）。
5. 调 JSON-RPC 导入插件接口，传该插件名 → 服务端 `require` 插件并执行 `hello()` → 回显插件返回值。
6. 插件内用同步/`async/await` 返回结果：如 `execSync('env')` 找数据库容器 IP，用内置 `mysql2` 连接并 `select flag from ...`，或直接 `exec` 命令。
7. 进阶：若容器与目标库隔离，利用 `--link` 注入的环境变量（`*_PORT_3306_TCP_ADDR` 等）定位内网服务，再用内网凭据（常与 Web 登录同口令）连库取 flag。

## PoC

```js
// 1) 上传此插件文件（示例文件名 payload.js），按 upload 路由规则得到插件名
const { execSync } = require('child_process');
exports.hello = async function () {
  // 读 docker --link 注入的环境变量，找内网数据库地址
  const env = execSync('env').toString();
  const mysql = require('mysql2/promise');      // 依赖已在 package.json 中
  const conn = await mysql.createConnection({
    host: 'DB_HOST_FROM_ENV', user: 'U', password: 'P', database: 'D'
  });
  const [rows] = await conn.execute('select flag from flag_table');
  return rows;
};
```

```http
POST /jsonrpc HTTP/1.1
Content-Type: application/json
Cookie: <登录后会话>

{"jsonrpc":"2.0","id":1,"method":"<导入插件的方法名>","params":["payload"]}
```

```text
# 导入成功 → 服务端 require 插件目录下的 payload.js → 自动调用 exports.hello()
# hello 是 async，返回值含查询结果；execSync 也可直接执行任意系统命令
```

## 变体与关联

- 关联：[[web-nodejs-ssji-eval-function-command-execution]]（可控输入进 eval/Function 的代码注入）、[[web-nodejs-ssti-pug-template-upload-function-constructor-rce]]（上传 .pug 模板后 constructor 构造 Function）、[[web-nodejs-ssti-ejs-announcement-content-rce]]（EJS 模板渲染 → 命令执行）——都是 Node.js 侧代码执行入口，本卡的入口是「插件导入 = 官方的 require 任意文件」。
- 关联：[[pentest-recon-github-repo-history-secret-mining]]（GitHub 仓库历史/分支/提交差异中的凭据挖掘）与本卡第 2 步同源。
- 上传绕过的各种变体可参考 file-upload 黑名单卡（尾空格、大小写、固定长度截断、in_array 松散等）。
- 变体：插件加载形式可能不是 `require(pluginDir + name)`，而是 `require.resolve`、`import()`、读取 `package.json` 的 `main`、或 `child_process.fork`；只要文件落在目标目录且导入动作会执行它，思路相同。
- 边界：需要鉴权与可写插件目录；插件名可能被白名单/正则限制；若插件以 worker 子进程或沙箱加载，权限会受限；若 Node 以只读文件系统运行则上传不可落盘。

## 检测与防御

- 检测：审计插件导入路由是否存在用户可控的 `require`/`import`/`child_process` 调用；检查插件目录是否可被 Web 上传写入；监控服务进程中 `child_process.execSync`、访问 `env`、连接内网数据库的异常行为；对比请求里的插件名与磁盘新增 `.js` 文件的对应关系。
- 防御：插件必须签名/白名单且只从只读目录加载；禁止把上传目录纳入 `require` 搜索路径；插件在隔离进程/低权限容器中运行并限制可用的内置模块；源码仓库与历史提交做凭据清理（不留旧密码、不提交密钥）；上传接口做类型+内容+随机重命名；对 `jsonrpc` 的导入接口加鉴权与操作审计。
