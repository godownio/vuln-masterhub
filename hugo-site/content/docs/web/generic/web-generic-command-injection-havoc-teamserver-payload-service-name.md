---
id: web-generic-command-injection-havoc-teamserver-payload-service-name
title: Havoc C2 teamserver payload 编译参数命令注入：认证操作员把 Shell 元字符写进 Service Name，构建 Demon 时在 teamserver 上执行命令并回显
type: scenario
domain: web
path: web/generic
technique: c2-payload-builder-define-service-name-command-injection
tags:
- havoc
- c2
- command-injection
- rce
- websocket
- payload-builder
- authenticated
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1091
  verified_at: '2026-12-12T22:04:10+08:00'
  notes: 已对照原文与33张图核对：builder.go对FILETYPE_WINDOWS_SERVICE_EXE读取Service Name并拼SERVICE_NAME=转义引号+val+转义引号进Defines，Build用-D拼接、Cmd为exec.Command(sh,-c,cmd)且失败分支将stderr作为compile output回传；原文图27注入串含引号反斜杠前缀+-mbla+;cmd 1>&2+&& false+#，已据此修正原简化PoC并本地shell模拟确认原简化串会引号不闭合不执行。未在Havoc实机运行。
url: /docs/web/generic/web-generic-command-injection-havoc-teamserver-payload-service-name/
draft: false
kb_aliases:
- Havoc 授权 RCE
- Havoc payload builder 命令注入
- Service Name 命令注入
- compilerOptions.Defines 注入
- Havoc RCE
---

## 一句话结论

Havoc teamserver 生成 Windows Service 格式 Demon 时，把客户端可控的 `Service Name` 配置值直接拼成 `SERVICE_NAME=\"<值>\"`（引号带反斜杠转义）追加到 `compilerOptions.Defines`，再作为 `-D` 参数拼进整条编译命令，最终由 `exec.Command("sh", "-c", cmd)` 交给 shell 执行；拥有 teamserver 账号的操作员（或拿到凭据者）在 Service Name 中以引号+反斜杠前缀处理 define 的转义并注入 `;命令`，即可在 teamserver 主机上以服务进程权限执行任意命令，并借助编译失败的 stderr 回显结果。

## 原理

- **注入点**：`builder.go` 中当 `FileType == FILETYPE_WINDOWS_SERVICE_EXE` 时读取配置 `Config["Service Name"]`，非空则 `compilerOptions.Defines = append(..., "SERVICE_NAME=\""+val+"\"")`（Go 源码中引号写成 `\"`，编译命令里的字面量为 `SERVICE_NAME=\"<值>\"`）。配置值来自客户端提交的 payload 配置（GUI 的 Payload 对话框或直接调用团队服务器 WebSocket API），未做字符白名单。
- **拼接到 shell**：`Build()` 遍历 `compilerOptions.Defines`，把每个 define 以 ` -D` + define 的形式追加到 `CompileCommand` 字符串；`CompileCmd` 调 `Cmd`，而 `Cmd` 的关键行是 `exec.Command("sh", "-c", cmd)`——整条编译命令交给 shell 解释，因此 define 中的 `"`、`;`、`$()` 等元字符会突破参数边界。
- **构造注入串**：define 拼接后命令片段为 `-DSERVICE_NAME=\"<值>\"`，其中的 `\"` 是字面反斜杠+引号；注入值以 `" ` 加若干反斜杠开头，先抵消/跳出 define 的这层转义（否则残余的 `\"` 会造成引号不闭合、后续命令不执行，原文图27脚本即为此构造），再跟无效编译参数（如 `-mbla`）让编译报错；用 `;命令 1>&2` 把命令输出重定向到 stderr；再用 `&& false` 强制编译命令以非零状态退出；末尾 `#` 注释掉 define 尾部残余的 `\"` 与后续编译参数。报错分支里 `Cmd` 会把捕获的 stderr 通过 `SendConsoleMessage("Error", "compile output: "+stderr)` 发回客户端，从而把命令输出显示在 Building Console，实现回显。
- **权限与前提**：payload 生成是操作员功能，需要有效 teamserver 账号（API 登录）。teamserver 常以 root/高权限运行，注入命令继承该权限；注入发生在服务端编译前，与目标 Agent 是否上线无关。
- **为什么不是“客户端”注入**：配置虽由客户端填写，但拼接与 `sh -c` 执行都发生在 teamserver 的 Builder 内，因此是服务端命令注入；任何能调用生成接口的账号都可触发。

## 触发条件

- 目标为存在该缺陷的 Havoc teamserver 版本（原文写作时未修复；使用前核对发行说明）。
- 攻击者持有有效 teamserver 账号，或通过配置泄露/弱口令等获得登录能力。
- teamserver 主机装有编译工具链（正常生成 payload 即具备），且 `sh` 可用（Linux 部署）。
- 生成格式选择 Windows Service Exe（或任何会把 Service Name 写入 defines 的格式）。

## 利用步骤

1. 以操作员身份登录 teamserver（GUI，或按 WebSocket 协议直接调用 API）。
2. 发起 Demon payload 生成请求：AgentType=Demon、Arch=x64、Format 选 Windows Service Exe，`Service Name` 填入注入串（引号+反斜杠前缀处理 define 转义 + `-mbla` + `;命令 1>&2` + `&& false #` 的结构）。
3. 服务端 `Build()` 拼出带注入片段的编译命令并 `sh -c` 执行；命令以 teamserver 进程权限运行。
4. 编译失败分支把 stderr 作为 "compile output" 回传，Building Console / API 响应中即可看到命令输出；命令无输出时改用出网请求（curl/wget 回连）或写文件验证。
5. 若注入串被前端过滤，直接用 WebSocket 客户端构造 JSON 提交配置，绕过 GUI 侧限制。

## PoC

```text
Service Name 注入值结构（原文图27脚本以 8 个源码反斜杠表示 4 个实际反斜杠，数量以能平衡 define 转义为准）：
" \\\\" -mbla; <命令> 1>&2 && false #
即：前缀引号+反斜杠处理 SERVICE_NAME=\"..\" 的转义（只用 `" -mbla; ...` 会因残余 \" 引号不闭合、整条命令不执行）→ 无效参数 -mbla 制造编译错误 → ; 后执行命令并把输出重定向到 stderr → && false 强制编译命令失败 → # 注释掉残余引号与后续编译参数，触发编译输出回显
```

```json
// 经 teamserver WebSocket API 触发 payload 构建（字段以实际版本协议为准；Config 是二次转义的 JSON 字符串）
{"Body":{"Info":{"AgentType":"Demon","Arch":"x64",
  "Config":"{\"Service Name\":\"<上述注入串，按 JSON 规则逐层转义>\"}",
  "Event":5,"OneTime":"true","Time":"<hh:mm:ss>","User":"<operator>"}}}
```

## 变体与关联

- 变体：其它进入 `compilerOptions.Defines` 的配置项（宏定义类字段）同样可能构成注入面；任何把客户端配置拼进 shell 字符串的构建器都适用同一思路。
- 关联：同产品的未授权 SSRF（伪造 agent + socket 转发）可把本接口从“需账号”变为可经本机回环触发的组合链（另卡：SSRF 经原始 TCP 完成 WebSocket 升级打本机管理接口）。
- 关联：通用命令注入卡中“参数拼进 shell 字符串导致元字符逃逸”的判定与利用方式一致；本卡特殊点在触发面是 C2 构建设备与“-mbla + stderr 回显”技巧。
- 边界：需要有效账号；`-mbla` 依赖编译器对未知参数报错的行为；若部署改为参数数组调用（不经 shell）则注入不成立。

## 检测与防御

- 修复：`Service Name` 等宏值只允许 `[A-Za-z0-9_.-]`；构建命令改用 `exec.Command("gcc", args...)` 参数数组，禁止 `sh -c` 拼接；对 defines 做转义或引号封装。
- 加固：teamserver 最小权限运行（非 root）、限制 API 访问来源（管理网/回环+跳板）、强口令与多因素；构建过程放入一次性容器。
- 检测：编译命令中出现 `-mbla`、`;`、`1>&2`、`&&` 等异常片段；`sh -c` 子进程派生 curl/wget/bash；Building Console 出现非编译器的命令输出；非常规账号触发 payload 构建。
