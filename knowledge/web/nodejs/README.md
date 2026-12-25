# Node.js Web

## 这层是什么

原型链污染、反序列化、模板注入与依赖漏洞。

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

- [原型链污染](prototype-pollution/README.md) —— 原型链污染的形成、利用与 RCE 链。
- [Node.js 反序列化](deserialization/README.md) —— node-serialize、serialize-javascript 等。
- [Node.js 模板注入](ssti/README.md) —— EJS、Pug、Handlebars 等模板注入。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [@vitejs/plugin-vue ≤ 6.1.0 开发服务器任意文件读取：?vue&src=1 让 load 钩子直接 fs.readFileSync 绕过 server.fs allow/deny，加 import 经 /@fs/ 可读任意绝对路径](web-nodejs-vite-plugin-vue-query-vue-src-arbitrary-file-read.md) | draft | high | 2026-12-25 |
| [Bun 1.1.8 Shell 模板命令注入：$.escape 漏转义 tab/反引号/< + 重定向解析 bug 绕过引号](web-nodejs-bun-shell-escape-redirect-command-injection.md) | verified | high | 2026-11-08 |
| [Calibre 转换器 outputType 文件名注入：../ 任意文件写 + 777/软链接绕过 fs.protected_symlinks 写 neil authorized_keys](web-nodejs-calibre-outputtype-path-traversal-symlink-ssh-key.md) | verified | medium | 2026-11-08 |
| [ChanCMS ≤3.3.2 采集接口 new Function 代码注入：parseData 直接作为函数体执行](web-nodejs-chancms-gather-new-function-code-injection.md) | verified | high | 2026-11-05 |
| [CVE-2017-14849 Express Send 静态目录穿越：Send pipe 只校验 normalize 结果不回写 + Node 8.5.0 path.posix.normalize 删除 ../.. 语义缺陷，越 root 读文件](web-nodejs-express-send-normalize-root-traversal-cve-2017-14849.md) | verified | medium | 2026-11-14 |
| [Dokploy v0.26.6 certificates.create：certificatePath 路径穿越以 root 写 chain.crt](web-nodejs-dokploy-certificate-path-traversal-file-write.md) | verified | high | 2026-11-05 |
| [Dokploy v0.26.6 Compose appName 存储型命令注入：TAB 绕过 cleanAppName，stop 时 docker stack rm 执行](web-nodejs-dokploy-compose-appname-stored-command-injection.md) | verified | high | 2026-11-05 |
| [Dokploy v0.26.6 destination.testConnection：accessKey 闭合双引号注入 rclone 命令执行](web-nodejs-dokploy-destination-testconnection-rclone-command-injection.md) | verified | high | 2026-11-05 |
| [eval 正则白名单只放行 Math 与运算符：Math.constructor 取 Function 并用 fromCharCode 构造字符串 RCE](web-nodejs-eval-math-constructor-allowlist-bypass.md) | verified | high | 2026-11-15 |
| [eval 注入回显：异步 child_process 返回对象导致页面只显示 [object Object]，改用 execSync 或 spawnSync(...).stdout.toString() 同步取输出](web-nodejs-eval-consolelog-wrapper-sync-child-process-output.md) | verified | high | 2026-11-16 |
| [Express JSON 传数组/对象让 /[<>]/ 正则过滤失效：RegExp.test(对象) 按 [object Object] 判定，存库转字符串后还原存储型 XSS](web-nodejs-regex-test-object-tostring-filter-bypass-xss.md) | verified | high | 2026-12-20 |
| [Express View 按扩展名 require 任意模块：rename 穿越写 node_modules/<ext>/index.js 触发 require 执行（ezjs）](web-nodejs-express-view-ext-require-node-modules-rce.md) | verified | high | 2026-11-08 |
| [Express 同名参数数组被 JSON.parse 隐式逗号拼接：绕过逗号与子串过滤构造 JSON](web-nodejs-express-duplicate-query-array-json-parse-bypass.md) | verified | high | 2026-11-15 |
| [Express 对象参数 toString 相同：a[x]=1&b[x]=2 让 a!==b 且 md5(a+flag)===md5(b+flag) 同时成立](web-nodejs-express-object-tostring-md5-equal-bypass.md) | verified | high | 2026-11-13 |
| [Express 拼接 SQL 时 String.replace 的替换值注入：用 $` 触发特殊替换模式引入模板前缀，免引号完成 SQLi](web-nodejs-string-replace-dollar-backtick-sqli.md) | verified | high | 2026-12-12 |
| [Express 数组参数拼接哈希登录绕过：username[]=admin&password=admin 通过 length/相等/字面量三重校验](web-nodejs-express-array-concat-hash-login-bypass.md) | verified | high | 2026-11-17 |
| [Express 查询参数对象/数组类型混淆：绕过 typeof string 守卫与逐字符过滤，for..of 元素拼接实现路径穿越读文件](web-nodejs-express-query-param-object-array-type-confusion-traversal.md) | verified | high | 2026-12-14 |
| [Express 校验 try/catch 吞异常：checkcode 传长度 16 的数组使 toLowerCase 抛 TypeError，跳过比对直接返回 flag](web-nodejs-auth-checkcode-array-tolowercase-exception-swallow.md) | verified | high | 2026-11-14 |
| [express-session 只对 sessionID 签名 + session-file-store 把 sessionID 直接 path.join：拿到 secret 后签恶意 sessionID 穿越到任意 JSON 文件伪造 session](web-nodejs-session-file-store-signed-sessionid-path-traversal-session-forgery.md) | verified | medium | 2026-12-16 |
| [fs.readFileSync 接受 file: URL 对象：参数注入 file[href]/file[origin]/file[protocol]/file[pathname] 读取任意文件](web-nodejs-fs-readfilesync-url-object-arbitrary-file-read.md) | verified | high | 2026-11-13 |
| [gray-matter 的 JS front-matter 引擎把用户可控字符串当 JavaScript 求值导致 RCE](web-nodejs-gray-matter-js-frontmatter-rce.md) | verified | high | 2026-11-08 |
| [ioredis zadd 数组参数扁平化注入：一个 username 写入多个排行榜成员与任意分数](web-nodejs-ioredis-zadd-array-argument-injection.md) | verified | high | 2026-11-07 |
| [JS 正则关键字黑名单绕过：拼接/模板字符串/十六进制/Unicode/base64/fromCharCode 运行时构造被禁字符串](web-nodejs-js-keyword-regex-string-construction-bypass.md) | verified | high | 2026-11-09 |
| [JS 表达式黑名单绕过：字符串拼接 constructor 取 globalThis，读 process.env 密钥](web-nodejs-expression-blacklist-string-concat-process-env.md) | verified | high | 2026-11-06 |
| [jsonpath-plus 表达式注入 RCE：用户可控 JSONPath 经 constructor.constructor 执行代码，数组键名绕过 constructor 黑名单（CVE-2024-21534/CVE-2025-1302）](web-nodejs-jsonpath-plus-expression-rce-constructor-blacklist-bypass.md) | verified | high | 2026-12-11 |
| [jsPDF Node.js nodeReadFile 任意文件读取：loadFile/addImage/html/addFont 路径直入 fs（CVE-2025-68428）](web-nodejs-jspdf-node-readfile-arbitrary-file-read.md) | verified | high | 2026-11-05 |
| [mongo-express CVE-2019-10758：/checkValid 的 document 参数进 toBSON 原生 vm eval，constructor.constructor 逃逸后 child_process 命令执行](web-nodejs-mongo-express-tobson-vm-sandbox-escape-rce.md) | verified | high | 2026-12-14 |
| [MongoDB 嵌套对象注入：可控 JSON 的 $regex 进入 findOne 做前缀盲注](web-nodejs-mongodb-json-operator-injection-prefix-oracle.md) | verified | high | 2026-11-06 |
| [n8n 1.116 tournament 表达式沙箱逃逸：this 绑定全局 + 属性黑名单不全导致 process.mainModule RCE](web-nodejs-n8n-tournament-expression-this-global-mainmodule-rce.md) | verified | high | 2026-11-06 |
| [n8n CVE-2026-1470 表达式沙箱逃逸：with(function(){}) 作用域 + 局部 constructor 变量绕过 AST 黑名单](web-nodejs-n8n-with-scope-constructor-ast-bypass-cve-2026-1470.md) | verified | high | 2026-11-06 |
| [n8n encryptionKey 派生 JWT 密钥：读配置与数据库后伪造 admin 会话](web-nodejs-n8n-encryptionkey-jwt-forgery-admin-takeover.md) | verified | high | 2026-11-05 |
| [n8n Form 端点 Content-Type 混淆：JSON 体控制 filepath 实现无认证任意文件读取（CVE-2026-21858）](web-nodejs-n8n-form-content-type-confusion-file-read.md) | verified | high | 2026-11-05 |
| [n8n Git 节点 addConfig 注入 core.hooksPath：克隆非裸仓库后 commit 触发恶意 Hook RCE（CVE-2025-65964）](web-nodejs-n8n-git-node-addconfig-hookspath-rce.md) | verified | high | 2026-11-06 |
| [n8n Git 节点 Clone 任意文件写入：repositoryPath 未校验导致覆盖敏感目录并 RCE（CVE-2026-21877）](web-nodejs-n8n-git-clone-arbitrary-file-write-rce.md) | verified | high | 2026-11-06 |
| [n8n Git 节点裸仓库 Hook 执行：克隆数据被识别为可执行 Hook 导致认证用户 RCE（CVE-2025-62726）](web-nodejs-n8n-git-node-bare-repo-hook-rce.md) | verified | medium | 2026-11-06 |
| [n8n Git 节点读取被篡改 .git/config：core.sshCommand 注入导致认证用户 RCE（CVE-2026-27498）](web-nodejs-n8n-git-node-gitconfig-sshcommand-rce.md) | verified | medium | 2026-11-06 |
| [n8n Pyodide Python Code 节点沙箱逃逸：js.XMLHttpRequest.constructor 取宿主 Function 读文件/execSync RCE（CVE-2025-68668）](web-nodejs-n8n-pyodide-xmlhttprequest-constructor-host-function-escape.md) | verified | high | 2026-11-06 |
| [n8n Pyodide Python Code 节点：遍历 globals() 找未封锁 constructor.constructor 的 JS 代理（items）逃逸（CVE-2025-68668 变体）](web-nodejs-n8n-pyodide-globals-constructor-enumeration.md) | verified | high | 2026-11-06 |
| [n8n Python Code 节点仅封 os.system：ctypes.CDLL(None).system 直接调用 libc 绕过（CVE-2025-68668 另一路径）](web-nodejs-n8n-python-ctypes-cdll-system-sandbox-bypass.md) | verified | medium | 2026-11-06 |
| [n8n Python 任务运行器 AST 黑名单漏掉 obj：e.obj 取回未过滤 builtins，字符串格式化绕过 __import__ 检测 RCE（CVE-2026-0863）](web-nodejs-n8n-python-task-runner-eobj-sandbox-escape-rce.md) | verified | high | 2026-11-06 |
| [n8n 后台 Execute Command 节点：登录后建工作流直接执行系统命令](web-nodejs-n8n-authenticated-execute-command-workflow-rce.md) | verified | high | 2026-11-05 |
| [n8n 表达式字段 vm2 沙箱逃逸：process.mainModule.require 执行系统命令（CVE-2025-68613）](web-nodejs-n8n-expression-sandbox-escape-rce.md) | verified | high | 2026-11-05 |
| [n8n 表达式沙箱补丁绕过：对象解构计算属性键欺骗 AST，原型链取 Function 构造器执行任意 JS（CVE-2026-25049 变体）](web-nodejs-n8n-object-destructuring-computed-key-ast-bypass.md) | verified | high | 2026-11-06 |
| [n8n 表达式解构赋值沙箱逃逸：CVE-2026-25049 从工作流创建到 child_process RCE](web-nodejs-n8n-expression-destructuring-constructor-rce-cve-2026-25049.md) | verified | high | 2026-11-06 |
| [Next.js Server Actions 以 Host 头拼接内部请求：改 Host 指向攻击者后 302 跳内网，实现带 Next-Action 头的请求转发 SSRF（CVE-2024-34351）](web-nodejs-nextjs-server-action-host-header-ssrf.md) | verified | high | 2026-11-08 |
| [Next.js 中间件认证绕过（CVE-2025-29927）：伪造 x-middleware-subrequest 路径链跳过 middleware 访问 /admin](web-nodejs-nextjs-middleware-subrequest-auth-bypass-cve-2025-29927.md) | verified | high | 2026-11-07 |
| [NocoBase 未授权 RCE 链：gateway 路径穿越读 JWT 密钥 + public-forms 伪造 Token 绕过认证/ACL + workflow new Function 执行](web-nodejs-nocobase-public-forms-path-traversal-jwt-workflow-rce.md) | verified | low | 2026-11-05 |
| [Node-RED 编辑器未授权访问：inject + exec 节点执行系统命令（CNVD-2018-19316）](web-nodejs-node-red-unauth-editor-inject-exec-rce.md) | verified | high | 2026-11-07 |
| [Node.js + MongoDB $where 模板替换注入：用户可控键名未转义拼入 new RegExp 造成正则注入，按参数顺序把函数改写为字符串比较，借 ReferenceError 回显逐位爆破随机列名口令](web-nodejs-mongodb-regexp-key-injection-where-error-oracle.md) | verified | high | 2026-12-21 |
| [Node.js eval 接入字符白名单：允许 JSFuck 字符集即等于任意代码执行](web-nodejs-eval-jsfuck-char-whitelist-rce.md) | verified | high | 2026-11-05 |
| [Node.js Express JSON 登录接口 password 传布尔 true 绕过口令校验：false/null/0 被视为缺参，true 通过第一因素进入 PIN 校验](web-nodejs-express-json-password-boolean-true-auth-bypass.md) | verified | low | 2026-12-19 |
| [Node.js Express JSON 登录接口 username 传数组：Array.toString 拼进 SQL IN() 按 id 枚举用户，错误响应泄露 .replace 调用与内部 API 请求](web-nodejs-express-json-username-array-in-clause-user-enumeration.md) | verified | medium | 2026-12-19 |
| [Node.js fs.readFile 过滤绝对路径与 ..：借 .config/bin/process_informations → /proc 软链接读 /proc/self/root 下任意文件](web-nodejs-fs-readfile-proc-symlink-filter-bypass.md) | verified | high | 2026-11-08 |
| [Node.js HTTP Server.prototype.emit 劫持 + Accept 头路由 + AES 通道内存马/文件马](web-nodejs-http-server-emit-hijack-header-aes-memshell.md) | verified | medium | 2026-11-06 |
| [Node.js MongoDB 查询对象注入：不存在的 _bsontype 使条件不被序列化，findOne({}) 命中第一个用户，nodemailer address 对象把新密码寄给攻击者](web-nodejs-mongodb-bson-unknown-bsontype-empty-query-takeover.md) | verified | high | 2026-12-14 |
| [Node.js SSJI 代码注入：可控输入进入 eval 或 Function 构造器，经 child_process 执行命令](web-nodejs-ssji-eval-function-command-execution.md) | verified | high | 2026-11-15 |
| [Node.js 命令执行 WAF 绕过：exec/execSync 关键字被禁时改用 spawn/spawnSync 等价 API 执行同一命令](web-nodejs-child-process-exec-keyword-waf-spawn-bypass.md) | verified | high | 2026-11-09 |
| [Node.js 插件导入功能加载用户可控 JS 文件：上传或源码泄露定路径，JSON-RPC 导入后自动执行 hello 方法即任意代码执行](web-nodejs-plugin-import-jsonrpc-require-js-hello-rce.md) | verified | medium | 2026-12-19 |
| [Node.js 自动分号插入陷阱：return 后换行让随机口令函数返回 undefined，登录口令退化为常量 undefined1337 可静态预测](web-nodejs-asi-return-newline-undefined-password-predict.md) | verified | high | 2026-12-20 |
| [Node.js 递归 merge 批量赋值覆盖 JWT secretKey 与 eval 代码：Reflect.ownKeys 找 eval/Buffer + base64 绕过黑名单](web-nodejs-merge-mass-assignment-jwt-secret-eval-code-reflect-bypass.md) | verified | high | 2026-12-13 |
| [Node.js 递归 merge 过滤 __proto__ 仍可 mass assignment：/changepassword 注入 isAdmin 提权并链到 vm2 逃逸](web-nodejs-merge-proto-filter-mass-assignment-isadmin.md) | verified | high | 2026-11-06 |
| [Node.js+MongoDB ObjectID 鸭子类型与报错消息注入：toHexString/id.length 伪造令任意对象进入查询，$gt 后的未知操作符键名带进 err.message 被 eval 执行](web-nodejs-mongodb-objectid-ducktype-operator-error-eval-rce.md) | verified | high | 2026-12-16 |
| [Node.js/Express 内存马：劫持 server._events.request 植入 HTTP 命令通道](web-nodejs-express-request-listener-memshell.md) | verified | high | 2026-11-05 |
| [OpenCode <1.1.10 url 参数加载会话 → Markdown HTML XSS → 本地 pty API 任意命令执行（CVE-2026-22813）](web-nodejs-opencode-ai-url-param-xss-local-pty-rce.md) | verified | high | 2026-11-06 |
| [OpenCode Web 无认证 shell 接口 + 宽松 CORS：任意网页跨域请求本地 4096 执行命令（CVE-2026-22812）](ai-security-agent-security-opencode-web-unauth-shell-cors-rce-cve-2026-22812.md) | verified | high | 2026-11-06 |
| [opencode-ai 1.2.16 /experimental/worktree：startCommand 进 bash -lc 的盲 RCE](web-nodejs-opencode-ai-worktree-startcommand-bash-rce.md) | verified | high | 2026-11-06 |
| [opencode-ai 1.2.16 /file/find：pattern 经 args.join 后进 ${{ raw }} 触发 shell 注入](web-nodejs-opencode-ai-file-find-raw-shell-injection.md) | verified | high | 2026-11-06 |
| [Orval MSW 生成器路径注入：OpenAPI 路径单引号未转义导致生成代码 RCE](web-nodejs-orval-msw-route-path-code-injection.md) | verified | medium | 2026-11-06 |
| [pm2 3.5.1 模块名命令注入：module_name 进入 spawn(npm install, {shell:true}) 被 `;` 拼接执行任意命令](web-nodejs-pm2-module-name-install-command-injection.md) | verified | high | 2026-12-14 |
| [PostCSS 8.5.12–8.5.22 残余面：合法 .map 读取与 sourcesContent 源码泄露](web-nodejs-postcss-previous-sourcemap-ingestion.md) | verified | high | 2026-11-05 |
| [PostCSS sourceMappingURL 注释任意文件读取与异常前缀泄露（CVE-2026-45623）](web-nodejs-postcss-sourcemappingurl-arbitrary-file-read.md) | verified | high | 2026-11-05 |
| [React Native CLI Metro /open-url 端点命令注入 RCE（CVE-2025-11953）](web-nodejs-react-native-metro-open-url-command-injection.md) | verified | medium | 2026-11-05 |
| [React Router @react-router/node createFileSessionStorage 未配置 secrets：会话 id 篡改经 getFile 路径穿越任意文件写入（CVE-2025-61686）](web-nodejs-react-router-file-session-id-traversal-write.md) | verified | high | 2026-11-05 |
| [Rocket.Chat 内网 MongoDB 未授权改管理员 + Incoming WebHook 集成脚本 RCE：改 users 集合 roles/password 接管后台，再用 Node 脚本反弹 shell](web-nodejs-rocketchat-mongodb-unauth-admin-webhook-rce.md) | verified | high | 2026-11-12 |
| [RSS/采集爬虫把被爬页面 script 内容当 JS 执行：id 路径穿越扩大抓取面 + fromCharCode 绕过引号编码的存储型 Node RCE](web-nodejs-crawler-page-script-function-eval-injection.md) | verified | high | 2026-11-16 |
| [Sequelize findAll(req.query) 查询选项注入：include/on 越权读取被踢成员的 secret](web-nodejs-sequelize-findall-query-options-include-on-injection.md) | verified | high | 2026-11-07 |
| [Strapi 密码重置 NoSQL 注入：code 传 {"$gt":0} 重置管理员密码并获取 JWT](web-nodejs-strapi-password-reset-nosql-injection.md) | verified | high | 2026-11-05 |
| [Strapi 管理员插件安装命令注入：execa 拼接 plugin 参数导致 RCE（CVE-2019-19609）](web-nodejs-strapi-plugin-install-command-injection.md) | verified | high | 2026-11-05 |
| [tedious BulkLoad 表名拼接注入：20.4.2 只转义列名，newBulkLoad() 的 this.table 仍原样拼进 CREATE TABLE，表名 `dbo.imported(x int); WAITFOR DELAY '00:00:03'; CREATE TABLE dbo.pwned_table_wait` 借生成器补的 ( 接住第二张表仍执行第二条语句](web-nodejs-tedious-bulkload-table-name-this-table-concat-sqli.md) | verified | high | 2026-12-25 |
| [tedious BulkLoad.addColumn 列名 T-SQL 标识符 ] 未转义：列名 `x] nvarchar(100) NULL); WAITFOR DELAY ...; CREATE TABLE ...[z` 提前闭合 [x] 并借尾缀 [z 接住生成器补的 ] 与列定义，经 getTableCreationSql() 的 CREATE TABLE 多语句批执行任意 T-SQL（CVE-2026-150443，20.4.2 以 ]] 转义修复）](web-nodejs-tedious-bulkload-addcolumn-bracket-identifier-escape-sqli.md) | verified | high | 2026-12-25 |
| [token 身份 ID 由两段哈希逐位异或求和生成：令 p*q=n 使两哈希相同，异或和归零伪造 id=0](web-nodejs-hash-xor-sum-zero-admin-id-forgery.md) | verified | high | 2026-12-14 |
| [Vite .svg 扩展名触发 asset 内联绕过 fs.allow 读任意文件（CVE-2025-31486）](web-nodejs-vite-fs-allow-svg-inline-bypass-cve-2025-31486.md) | verified | high | 2026-12-10 |
| [Vite ?import&?inline=1.wasm?init 触发 inline 内联绕过 fs.allow 读任意文件（CVE-2025-31125）](web-nodejs-vite-fs-allow-wasm-inline-bypass-cve-2025-31125.md) | verified | high | 2026-12-10 |
| [Vite ?import&raw?? 尾随问号绕过 CVE-2024-45811 修复再读任意文件（CVE-2025-30208）](web-nodejs-vite-fs-allow-trailing-query-separator-bypass-cve-2025-30208.md) | verified | high | 2026-12-10 |
| [Vite @fs 加 ?raw/?import&raw 绕过 server.fs.allow 读取任意文件（CVE-2024-45811）](web-nodejs-vite-fs-allow-raw-query-bypass-cve-2024-45811.md) | verified | high | 2026-12-10 |
| [Vite @fs 白名单校验只取 # 前缀、文件读取却解析 # 后 ../ 的路径混淆（CVE-2025-32395）](web-nodejs-vite-fs-allow-hash-fragment-bypass-cve-2025-32395.md) | verified | high | 2026-12-10 |
| [Vite CVE-2025-31486 另一条 payload：路径内 ?/../ 让 cleanUrl 白名单校验截断、raw 读取仍按原始 URL 目录穿越](web-nodejs-vite-fs-allow-inpath-question-cleanurl-traversal-cve-2025-31486.md) | verified | high | 2026-12-10 |
| [Vite fsServeRoot 在 URL 编码路径上做相对判断，%2e%2e%2f 穿越读任意文件（CVE-2022-35204）](web-nodejs-vite-fsserverroot-encoded-traversal-cve-2022-35204.md) | verified | medium | 2026-12-10 |
| [Vite 开发模式源码泄露：/src 直读 + /@fs 读服务器源码，硬编码 JWT secret 与 flag](web-nodejs-vite-dev-server-source-leak-fs.md) | verified | high | 2026-11-06 |
| [vm2 沙箱内 Buffer slab 未初始化内存泄漏：布尔 oracle 逐位提取 JWT secret](web-nodejs-vm2-buffer-slab-jwt-secret-leak.md) | verified | high | 2026-11-06 |
| [webpack 未关 sourcemap 泄露源码 + upload 接口未鉴权：npm 数组参数被 shell 拼接执行反引号命令注入拿 shell，AWS Lambda 内用 aws-sdk 角色凭证列桶读 S3 对象](web-nodejs-webpack-sourcemap-unauth-upload-npm-array-command-injection-lambda-s3.md) | verified | medium | 2026-12-15 |
| [YApi <=1.19.2 接口 mock 脚本 RCE：注册建项目写脚本，访问接口经 vm 逃逸执行命令](web-nodejs-yapi-mock-script-vm-rce.md) | verified | high | 2026-11-09 |
| [YApi v1.10.2 未授权 RCE：匿名注册 + project.copy 脚本注入 + 原生 vm 沙箱逃逸](web-nodejs-yapi-project-copy-script-vm-unauth-rce.md) | verified | high | 2026-11-05 |
| [上传 EJS 模板后经 rename 路径穿越覆盖 views 模板：渲染时执行 Node 内嵌代码](web-nodejs-ejs-upload-rename-traversal-view-overwrite-rce.md) | verified | high | 2026-12-12 |
| [全局正则 lastIndex 状态残留 + TypeError 阻断重建绕过封禁（in 运算符误用）](web-nodejs-regexp-global-lastindex-state-auth-bypass.md) | verified | high | 2026-11-12 |
| [权限黑名单只做 includes 严格比较：rights 传数组 ["n"] 绕过，config[数组] 经 ToPropertyKey 取出敏感配置](web-nodejs-array-key-blacklist-bypass-config-leak.md) | verified | high | 2026-12-14 |
| [自定义表达式语言函数的 eval 拼接注入：分号字符串参数把 JS 语句拼进 eval，在 Node.js 服务端执行任意 JS（fetch SSRF 读 EC2 元数据凭证）](web-nodejs-expression-language-eval-concat-semicolon-injection.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
