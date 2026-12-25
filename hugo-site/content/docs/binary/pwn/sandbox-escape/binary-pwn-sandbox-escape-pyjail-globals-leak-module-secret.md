---
id: binary-pwn-sandbox-escape-pyjail-globals-leak-module-secret
title: pyjail 长度≤9 的 eval 沙箱：globals() 打印模块命名空间，读取全局变量中的后门密钥
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-globals-leak-module-secret
tags:
- python
- pyjail
- sandbox-escape
- globals
- secrets-leak
- backdoor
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
  verified_at: '2026-12-10T18:48:49+08:00'
  notes: 已对照原文 lake lake lake 题核对：9 字符 globals() 回显全局字典泄露 key，再进后门 eval 执行命令，PoC 与原文一致；无来源泄漏
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pyjail-globals-leak-module-secret/
draft: false
kb_aliases:
- globals() 泄露密钥
- globals() 读取全局变量
- 9 字符 pyjail
- 后门 key 泄露
- eval 回显命名空间
---

## 一句话结论

eval 沙箱把长度限制到 9 个字符、并另设一个需要密钥的后门 eval 时，`globals()` 恰好是 9 字符：它返回当前模块的全局字典，程序回显 eval 结果就会把包括随机名变量在内的全部模块级变量（后门密钥）连同值打印出来，拿到密钥后可进入无长度限制的后门执行任意代码。

## 原理

- `eval`/`exec` 默认在调用者的全局命名空间中执行，而内建 `globals()` 无参调用返回的正是这个命名空间字典；模块级的函数、横幅字符串、以及保存密钥的变量全部在其中。
- dict 的 repr 会逐项输出 `键: repr(值)`，密钥变量即使被改名成 `key_<随机十六进制>` 也会连名带值一起泄露——攻击者不需要猜出变量名。
- 长度约束恰好被一个内建函数名满足：`globals()` 共 9 个字符（含括号），在 `len(code) > 9` 才拒绝的实现里可直接使用；程序对 eval 结果做了 print，回显构成完整泄露通道。
- 密钥本地不可知（源码中只有占位值，真实值只在远端进程），因此必须先通过泄露通道取得，再重新进入后门功能提交。
- 边界：秘密变量必须与 eval 处于同一 globals；eval 结果需被回显（print/日志/响应体）；若采用受限 globals 字典执行（如 `eval(code, {'__builtins__': {}})`）则该方法失效。

## 触发条件

- 程序在同一模块作用域内 eval 用户输入，且有长度上限（本例 >9 则拒绝），上限内不足以写出绕过程序逻辑的 payload。
- 模块全局里保存着某个校验秘密（后门密钥），且存在独立的、长度不限的 eval 后门等待该密钥。
- eval 结果会被输出。

## 利用步骤

1. 在主菜单选择受限功能，提交 `globals()`。
2. 从回显字典中定位可疑变量（名字含 key/secret 或值形如 32 位十六进制），记录其值。
3. 重新连接，选择后门功能，提交该密钥通过比对。
4. 后门处的 eval 不再受长度限制，提交 `__import__('os').system('sh')` 或直接读 flag 文件。

## PoC

```
> 1
> globals()
{'__name__': '__main__', ..., 'key_9b1d015375213e21': '<32 位密钥>', 'func': <function func ...>, 'backdoor': <function backdoor ...>, ...}
> 2
Please enter the admin key
> <32 位密钥>
> __import__('os').system('sh')
$ cat flag
```

## 变体与关联

- `vars()`（无参，5 字符）在模块作用域与 `globals()` 等价，长度上限更紧时优先；`dir()` 只给名字不给值，需配合逐项取值。
- 先用 `globals()` 泄出变量名、再用 `globals()['key_...']` 二次取值（需更长上限）也是同一泄露面。
- 相关卡：binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak（借 help 的 `__main__` 主题从 DATA 段泄露同一类秘密）；binary-pwn-sandbox-escape-python-set-builtin-fake-import-globals（从函数对象 `__globals__` 取全局字典，builtins 被清空时的进阶版）。

## 检测与防御

- eval 时传入干净的 globals（如 `{'__builtins__': {}}`），不要把秘密变量暴露进被求值作用域。
- 移除/替换 globals、vars、dir 等内省内置；用 AST 白名单替代 eval+长度限制。
- 密钥校验放到独立进程/服务，内存中不与不可信代码同域。
