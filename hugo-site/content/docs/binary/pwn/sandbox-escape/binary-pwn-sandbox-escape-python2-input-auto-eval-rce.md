---
id: binary-pwn-sandbox-escape-python2-input-auto-eval-rce
title: Python 2 的 input() 隐式 eval：提交 __builtins__.__import__('os').system(...) 直接命令执行
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python2-input-auto-eval-rce
tags:
- python2
- input
- eval
- pyjail
- sandbox-escape
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1051
  verified_at: '2026-12-10T18:49:00+08:00'
  notes: 已对照原文 python2 input 题核对：payload __builtins__.__import__(os).system(cat flag) 生效并回显 system 返回值 0，与 py2 input 语义一致；无来源泄漏
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python2-input-auto-eval-rce/
draft: false
kb_aliases:
- python2 input 逃逸
- input() 隐式 eval
- py2 jail input
- raw_input 对比
---

## 一句话结论

Python 2 的内建 `input()` 等价于 `eval(raw_input())`，会把用户输入当 Python 表达式在调用者作用域求值；只保留 input 读取用户输入的服务端程序，直接提交 `__builtins__.__import__('os').system('cat flag')` 就会执行系统命令，不存在需要绕过的过滤。

## 原理

- Python 2 中 `input(prompt)` 的语义是 `eval(raw_input(prompt))`：读取一行字符串后立即作为表达式解析执行，求值发生在调用者的全局/局部命名空间，`__builtins__` 可直接访问，因此能导入 `os` 并调用 `system`。
- 即使程序表面上只是「回显用户消息」，表达式已在 `input()` 内部执行完毕，命令副作用已经发生；打印出来的只是 `system()` 的返回值（通常为 0）。
- 这是语言层语义而非配置缺陷：任何使用 py2 `input()` 处理不可信输入的进程都暴露同等能力；安全写法是 `raw_input()`（只返回字符串）。
- 与 Python 3 的差异：py3 的 `input()` 返回 str、不求值，同一 payload 只会被回显成字符串，因此该手法仅适用于 Python 2 目标。
- 边界：运行环境必须是 Python 2；若程序把 input 结果再做单词拆分/白名单处理后拼接，则会退化为普通注入面；若 eval 环境被裁剪过 builtins，需要换用其它对象图。

## 触发条件

- 目标服务由 Python 2 解释器运行（banner、shebang、报错信息可识别版本）。
- 使用 `input()` 读取用户输入，且未对求值环境做任何限制。

## 利用步骤

1. 识别 Python 2 环境：Python 2 的 `input` 求值行为、错误信息格式、banner 均可辅助确认。
2. 直接提交表达式 `__builtins__.__import__('os').system('cat flag')`。
3. 命令输出回显；需要交互 shell 时改 `system('sh')` 或 `system('bash')`。

## PoC

```
> __builtins__.__import__('os').system('cat flag')
flag=...
0
```

## 变体与关联

- 若 `__builtins__` 被同名变量遮蔽，可换 `().__class__.__bases__[0].__subclasses__()` 等对象图遍历（即通用 pyjail 子类遍历手法）。
- 该语言语义是「不可信输入进入 eval」的最原始形态；py3 下等价场景是把输入显式交给 eval/exec（见库内各 pyjail 卡）。
- 代码审计时 `input()` 在 py2 代码库中应等同于 eval 注入点。

## 检测与防御

- Python 2 代码统一改用 `raw_input()`，禁止把不可信输入交给 `eval`/`exec`/`input`。
- 升级到 Python 3 并做语法/依赖扫描定位遗留 py2 服务。
- 服务端最小权限运行，flag/敏感文件与执行进程做权限隔离。
