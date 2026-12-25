---
id: binary-pwn-sandbox-escape-pyjail-help-pydoc-pager-command
title: pyjail 长度≤7 的 eval 沙箱：help() 进入 pydoc 帮助系统，在 --More-- 分页器中用 ! 执行命令
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-help-pydoc-pager-command
tags:
- python
- pyjail
- sandbox-escape
- help
- pydoc
- pager
- less
- more
- ctf
- length-limit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1051
  verified_at: '2026-12-10T18:48:31+08:00'
  notes: 已对照原文 level3 题核对：help() 进 pydoc 查 os 模块在 --More-- 分页器用 !cat flag 执行，PoC 与原文一致；无来源泄漏
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pyjail-help-pydoc-pager-command/
draft: false
kb_aliases:
- help() 逃逸
- pydoc 分页器 ! 命令
- --More-- 执行 shell
- 长度限制 pyjail help
- more/less 感叹号命令执行
---

## 一句话结论

当 eval 沙箱把单行输入长度压到 7 个字符以内时，`help()`（6 字符）仍能进入 Python 内置帮助系统；在 `help>` 提示符下查询 `os` 这类文档很长的模块会触发 pydoc 分页器（more/less），此时在 `--More--` 下输入 `!cat flag`，分页器会启动 shell 执行任意命令——后续输入完全绕开了 Python 层的长度与字符过滤。

## 原理

- `help()` 是 `_sitebuiltins._Helper` 的实例，不带参数调用进入交互式 help utility；`help>` 提示符下输入模块名，pydoc 会渲染并打印该模块的完整帮助文档（NAME / MODULE REFERENCE / DESCRIPTION / FUNCTIONS / DATA / FILE 等段）。
- pydoc 打印走分页器：Unix 下 `pydoc.getpager` 读取 `PAGER` 环境变量，默认用 `less`，部分环境/旧版本回退到 `more`。当文档超过一屏时，分页器接管终端并显示 `--More--` 之类的提示，等待用户按键。
- 关键差异在于「谁在读 I/O」：进入分页器后，终端 stdin 由分页器进程读取，而不是 Python 程序；`more`/`less` 均内置 `!command` 语法，会 fork 一个 shell 执行 command。攻击者此时输入的已不是 eval 的表达式，而是分页器命令，原沙箱的长度/字符黑名单完全不参与校验。
- 这就是典型的「二次输入通道」：第一行受长度约束，`help()` 只是合法短表达式；真正的载荷在第二个交互界面（分页器）里输入，校验器与执行环境发生错位。
- 边界：需要服务把交互式 stdin/pty 暴露给攻击者（如 nc 起的服务）；所选模块帮助文档必须超过一屏才会启动分页器，太短的文档会一次打印完不进入 pager；`PAGER` 被置空或环境中没有可用分页器时该链不成立；非 tty 环境下 pydoc 默认不分页。

## 触发条件

- eval/exec 求值用户输入，长度上限很短（本例 ≤7），但 `__builtins__` 未被裁剪，`help` 仍可用。
- 目标进程以交互方式运行，stdin 来自网络连接或 pty。
- 环境存在 more/less，且 `PAGER` 未被禁用或指向无 `!` 能力的分页器。

## 利用步骤

1. 连接服务，在第一行（长度校验行）提交 `help()`（6 字符，满足 ≤7）。
2. 在 `help>` 提示符下输入 `os`（或任意文档较长的模块，如 `sys`、`builtins`），让 pydoc 输出超过一屏，触发分页器。
3. 出现 `--More--` 后输入 `!cat flag`（more 与 less 均支持 `!` 前缀执行 shell 命令）；需要交互 shell 时输入 `!sh`。
4. 命令输出直接回显在终端；flag 读取完成。

## PoC

```
> help()
help> os
...
--More--!cat flag
flag=...
------------------------
--More--
```

## 变体与关联

- 同属「二次输入通道」家族的还有：`breakpoint()` 进入 Pdb 调试器后执行任意表达式（见 binary-pwn-sandbox-escape-python-jail-breakpoint-pdb）、`eval(input())` 打开第二条输入流（见 binary-pwn-sandbox-escape-python-recursive-input-length-limit-bypass）。
- `help()` 的另一个数据面用法（查看 `__main__` 泄露模块 DATA 与密钥）见 binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak。
- 若 Python 层的 help 被禁，可换其他能引出 pager 的入口（如 `license`、`credits` 等文档极长的对象；同样要求文档超屏）。

## 检测与防御

- 不要用 eval/exec 承载不可信输入；最小化 `__builtins__`（移除 help/breakpoint/input 等）。
- 服务进程关闭交互式 pty，或强制 `PAGER=cat`、`PYTHONBREAKPOINT=0`，避免进入分页器。
- 运行期用 seccomp/容器隔离禁止分叉与 execve；对 stdout 大量输出后出现 `!` 开头的输入做告警。
