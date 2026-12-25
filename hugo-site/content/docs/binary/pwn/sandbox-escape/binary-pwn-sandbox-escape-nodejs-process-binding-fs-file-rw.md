---
id: binary-pwn-sandbox-escape-nodejs-process-binding-fs-file-rw
title: Node.js 沙箱内无 require 时用 this.process.binding('fs') 读写任意文件：Error().stack + JSON.prune(this) 侦察沙箱全局与 moduleLoadList
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: nodejs-process-binding-fs-file-rw
tags:
- javascript
- nodejs
- vm
- sandbox-escape
- process-binding
- fs
- file-read
- file-write
- ssh-authorized-keys
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:48:34+08:00'
  notes: 已对照原文核对：Error().stack 调用栈输出（lodash.templateSources/evalmachine/runInContext/sandbox.js:95）、JSON.stringify(this) 循环引用报错后改用 JSON.prune(this) 枚举 process.version=v8.9.0 与 moduleLoadList、this.process.binding("fs") 枚举 access/close/open/read/rmdir/mkdir 均与原文一致；读 ~/.ssh/id_rsa、写 ~/.ssh/authorized_keys 是原文作者声明的能力，原文未贴实际 open/read/write 调用代码与运行结果，卡内已注明按 Node 版本核对参数、confidence=medium。dedup 复跑仅命中自身（trigram 1.0），related 均为不同入口/链。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-nodejs-process-binding-fs-file-rw/
draft: false
kb_aliases:
- process.binding('fs') 沙箱逃逸
- Node.js 沙箱任意文件读写
- this.process.binding fs
- JSON.prune(this) 枚举沙箱全局
- Error().stack 沙箱侦察
- moduleLoadList 沙箱
---

## 一句话结论

当 Node.js 进程内沙箱（如 `vm.runInContext` + lodash.template 求值环境）里 `require` 被拿走、但 `process` 仍能通过 `this` 访问时，`this.process.binding('fs')` 可以直接取到 Node 内部 C++ 层的 fs 绑定（`access`/`close`/`open`/`read`/`write`/`mkdir`/`rmdir`…），不依赖 `require('fs')` 就能读写任意文件（读 `~/.ssh/id_rsa`、把公钥写进 `~/.ssh/authorized_keys` 换 SSH 登录）；沙箱里用 `new Error().stack` 看调用栈定位沙箱实现，用循环安全序列化 `JSON.prune(this)` 枚举出 `this` 上的 `process` 与 `moduleLoadList`，作为前置侦察。

## 原理

- **`process.binding()` 是未被沙箱收走的内部入口**：`process.binding(name)` 是 Node 未文档化的内部 API，返回名字对应的 C++ 原生绑定对象；`binding('fs')` 正是 `lib/fs.js` 内部使用的那组文件操作函数。沙箱通常只删除/隐藏 `require`、`global.fs`、`child_process` 等 JS 层模块入口，却把 `process`（或其引用）留在了上下文里——此时 `binding('fs')` 根本没有被拦截，可直接拿到 C++ 文件操作能力。
- **绑定函数直接同步操作文件**：这些函数由 C++ 实现，直接在 JS 里传路径、flags、缓冲区和长度即可 open/read/write；能用它们读主机上的私钥，或打开 `~/.ssh/authorized_keys` 追加攻击者公钥，再正常 SSH 登录主机（虽然本意是逃出沙箱做网络回连，但写公钥已构成完整利用）。
- **调用栈侦察**：在只能 `print` stdout 的沙箱里，`var e = new Error(); print(e.stack)` 会打印 JS 调用栈，暴露lodash.template 模板源码位置（`lodash.templateSources[N]:行:列`）、`evalmachine.`、`ContextifyScript.Script.runInContext (vm.js:...)` 以及宿主调用点 `.../Router/sandbox.js:95`，据此能判断沙箱用的是 lodash 模板编译 + 原生 vm，并拿到宿主文件路径。
- **循环安全枚举**：`print(JSON.stringify(this))` 会因 `global` 等循环引用抛 `TypeError: Converting circular structure to JSON`；改用 `JSON.prune(this)`（或在 payload 里自带去环的递归遍历）后可以枚举 `this` 的键：`console`、`global`、`process`，并看到 `process.version`（原文 v8.9.0）、`process.title`、`process.moduleLoadList`（已加载的内部模块清单），从而确认 `process` 可达、探测环境版本。
- **边界**：前提是沙箱内 `this.process`（或沿原型链）可达；若应用把 process 代理/冻结/删除或把 binding 函数也封掉，需另找宿主引用；不同 Node 版本 `binding('fs')` 的函数签名与参数可能不同，需先打印枚举结果并按版本试探；写 `authorized_keys` 需目标用户家目录可写且 sshd 允许公钥登录。

## 触发条件

- 应用用进程内沙箱执行攻击者可控的 JS（vm/`vm.runInContext`、lodash.template 编译求值、自定义表达式引擎等），沙箱上下文的 `this` 或全局上能访问到 Node 的 `process` 对象；
- 应用禁用了 `require`/`fs`/`child_process` 等模块，但未移除 `process.binding`；
- 有回显通道（`print`/响应/日志）便于看调用栈与枚举输出；
- 目标 Node 进程对敏感文件有读写权限（例如以普通用户运行且能写 `~/.ssh/authorized_keys`）。

## 利用步骤

1. 在沙箱里执行 `var err = new Error(); print(err.stack);`（或 `function stackTrace(){var err=new Error(); print(err.stack);}`），从调用栈确认沙箱实现（lodash.templateSources、evalmachine、vm.js `runInContext`、宿主 `sandbox.js` 行号）。
2. 尝试 `print(JSON.stringify(this))`；如报循环引用错，改用 `JSON.prune(this)` 或自带去环遍历，枚举 `this` 的键，确认 `process` 存在并记下 `process.version`、`moduleLoadList`。
3. 执行 `var fs = this.process.binding('fs'); print(JSON.prune(fs));`，列出可用的 C++ 文件函数（`access`、`close`、`open`、`read`、`write`、`mkdir`、`rmdir`…）。
4. 按当前 Node 版本的函数签名，用 `open`/`read` 读取 `~/.ssh/id_rsa`（或 `/etc/passwd` 验证权限），或 `open` 后 `write` 向 `~/.ssh/authorized_keys` 追加攻击者公钥。
5. 直接用私钥 / 公钥 SSH 登录主机；若还需命令执行/回连，再配合 `process.binding('spawn_sync')` 起子进程（见关联卡）。

## PoC

```javascript
// 1) 沙箱内侦察：调用栈 + 循环安全枚举
function stackTrace() { var err = new Error(); print(err.stack); }
stackTrace();
// 输出片段：at stackTrace (lodash.templateSources[3354]:49:19)
//           at evalmachine.:38:49
//           at ContextifyScript.Script.runInContext (vm.js:59:29)
//           at /var/www/ClientServer/services/Router/sandbox.js:95:29

print(JSON.prune(this));     // 直接 JSON.stringify(this) 会 TypeError: Converting circular structure to JSON
// 输出包含: "console": {}, "global": "-pruned-", "process": {"version": "v8.9.0", "moduleLoadList": [...]}

// 2) 取原生 fs 绑定（不需要 require('fs')）
var fs = this.process.binding('fs');
print(JSON.prune(fs));
// { "access": "func access()", "close": "func close()", "open": "func open()",
//   "read": "func read()", "write": "func write()", "mkdir": "func mkdir()", "rmdir": "func rmdir()", ... }

// 3) 用绑定函数读写文件（具体参数/返回值按 Node 版本核对）
//    读 ~/.ssh/id_rsa 或 /etc/passwd；或 open ~/.ssh/authorized_keys 后 write 攻击者公钥
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-nodejs-process-binding-spawn-sync]]（同一 `this.process.binding` 思路的另一能力：`binding('spawn_sync')` 重实现 spawnSync 起子进程反弹 shell）。
- 关联：[[binary-pwn-sandbox-escape-nodejs-vm-constructor-constructor]]（原生 vm 用 `this.constructor.constructor` 取宿主 process 后再 `mainModule.require`；本卡是 process 已在沙箱内可达、没有 require 时直接走内部绑定）。
- 关联：[[binary-pwn-sandbox-escape-safer-eval-clearimmediate-constructor-process]]、[[binary-pwn-sandbox-escape-nodejs-eval-char-ast-filter-with-consolelog-eval]]（Node 运行时沙箱逃逸的其它入口与 `console.log`→`print`/`eval` 适配技巧）。
- 变体：`binding('fs')` 之外还可探 `binding('os')`、`binding('fs_event_wrap')` 等原生绑定；`Error().stack` 也可换成捕获异常后回显 `e.stack`；`JSON.prune` 可换自写 `Set` 去环遍历。
- 边界：process 被代理/冻结、binding 被列入黑名单、或沙箱把宿主能力全部切到独立 realm（isolated-vm）时该链不成立；写公钥需 sshd 开启 PubkeyAuthentication 且家目录权限合规。

## 检测与防御

- **根本防御**：不要把 `process` 暴露到沙箱上下文；进程内 JS 沙箱（vm 等）不是安全边界，不可信代码改用 `isolated-vm` 或独立进程/容器执行并限制文件系统与网络。
- **收敛能力**：移除或默认关闭用户自定义脚本/表达式功能；对必须注入的对象做白名单，避免把宿主对象（含 process、constructor 链）带进上下文。
- **检测**：用户脚本/表达式里出现 `process.binding`、`binding('fs')`、`JSON.prune`、`new Error().stack` 等特征；沙箱接口返回异常调用栈或大段对象枚举；Node 进程读取 `~/.ssh/id_rsa`、写入 `~/.ssh/authorized_keys` 等敏感文件行为。
- **代码审计**：搜索 `vm.createContext`、`vm.Script`、`runInContext`、`lodash.template` 与用户输入的交点；检查沙箱上下文是否传入 `process`/`global`/任何宿主对象。
