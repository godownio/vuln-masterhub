---
id: ctf-web-makefile-editor-build-recipe-command-execution
title: 在线 Makefile 编辑/构建功能命令执行：向将被执行的 target recipe 追加命令行，cat 被拦时用 tac 等价读取
type: scenario
domain: ctf
path: ctf/web
technique: makefile-recipe-appended-command-execution
tags:
- ctf
- web
- makefile
- command-execution
- build-service
- blacklist-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1110
  verified_at: '2026-12-13T03:25:25+08:00'
  notes: 已对照原文与图片08核对：在线编辑 Makefile 点击 Make 由 make 执行 clean recipe，追加 tac flag 读文件成功并回显 flag，cat 被拦时 tac 等价；原文仅给 tac flag 一行，卡内 Makefile 骨架为合理还原；PoC 未复跑
url: /docs/ctf/web/ctf-web-makefile-editor-build-recipe-command-execution/
draft: false
kb_aliases:
- Makefile 命令执行
- make 构建 RCE
- recipe 追加命令
- tac 绕过 cat 黑名单
- 在线编译服务 RCE
---

## 一句话结论

Web 应用允许用户在线编辑 Makefile 并点击构建时，Makefile 本身就是服务端以 shell 执行的脚本：把 `tac flag` 之类的命令行追加到会被执行的 target recipe（如 `clean:` 或 `all:` 下方，注意行首必须是 Tab），点 Make 即由 `make` 调 `/bin/bash` 执行任意命令；当 `cat` 等关键字被 WAF/黑名单拦截时，改用 `tac` 等等价命令读取目标文件。

## 原理

- **Makefile 是脚本**：`make` 对 target recipe 的每一行交给 `SHELL`（默认 `/bin/sh`，可被 `SHELL:=/bin/bash` 改写）执行；recipe 行必须以 Tab 缩进，否则语法错误。
- **用户可控即 RCE**：应用把用户编辑的 Makefile 保存到服务端并调用 `make`（构建/编译服务），用户就能在目标用户的权限下执行任意命令，无需依赖应用本身的其它漏洞。
- **执行哪个 target**：构建服务通常执行默认目标（第一个 target，常为 `all`）或页面指定的 target（如 `make clean`）。把命令加到会被调用的 target 的 recipe 中，或新增一个会被依赖的目标。
- **关键字绕过**：若 WAF 只拦 `cat`/`less` 等词，`tac`（按行逆序输出）可读单行 flag 文件且内容不变；或用 `$()`、变量拼接、通配符 `/f*` 等方式规避。
- **为什么成立**：构建系统天然具备执行任意 shell 的能力，应用为了“在线编译”把这份能力暴露给了用户输入，且没有沙箱/白名单。

## 触发条件

- Web 服务提供 Makefile 在线编辑和构建/编译按钮，且构建在服务端执行。
- 未对 Makefile 内容做命令白名单或沙箱隔离，进程权限可读目标文件。
- 存在可读取的 flag/敏感文件（或可写 web 目录）。

## 利用步骤

1. 打开题目，确认页面能编辑 Makefile 并点击 Make/构建，服务端返回编译输出。
2. 在会被执行的 target（如 `clean:`）recipe 中追加一行，行首用 Tab：`tac flag`（或 `id`、`ls`）。
3. 点击构建，观察 Output 中命令回显；若回显被截断可用 `tac flag > /dev/null` 等不可行时改用反向 shell/外带。
4. 若 `cat` 被拦，使用 `tac`、`head`、`awk`、`$IFS` 拼接等等价写入方式；也可用 `cp flag` 到静态目录再下载。

## PoC

```makefile
SHELL:=/bin/bash
all: HelloWorld
HellWorld:
	cc -o HelloWorld HelloWorld.o
clean:
	rm -f HelloWorld *.o
	tac flag
```

Makefile 语法要求 recipe 行首为 Tab；原文示例因为粘贴省略/被 WAF 过滤显示为 `tac flag`。

## 变体与关联

- 变体：构建服务的 Makefile 可能只允许改某个变量或 C 源码；此时可通过 `$(shell ...)` 函数、`include` 外部文件、`$(wildcard)` 等方式执行命令。
- 变体：`cat` 黑名单的等价命令还有 `tac`、`rev`、`head -c`、`awk 1`、`sed -n p`。
- 防御：不要在线执行用户可控构建脚本；如需在线编译，使用隔离容器、只读挂载、禁用 shell 函数与 `$(shell)`，并对目标文件权限做最小化。

## 检测与防御

- 检测：Makefile 内容出现新增 recipe 行、`$(shell`、`include` 可疑路径；构建进程派生子 shell 读取系统文件。
- 防御：构建沙箱化（无网络、无敏感文件、低权限）；Makefile 模板化并禁止用户编辑；对构建输出与进程行为审计。
