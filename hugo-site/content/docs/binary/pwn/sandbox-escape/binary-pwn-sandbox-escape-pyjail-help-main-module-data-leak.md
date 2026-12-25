---
id: binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak
title: pyjail 长度≤6 的 eval 沙箱：help() 查看 __main__ 模块帮助，从 DATA 段泄露全局变量与后门密钥
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-help-main-module-data-leak
tags:
- python
- pyjail
- sandbox-escape
- help
- pydoc
- __main__
- secrets-leak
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
  verified_at: '2026-12-10T18:48:40+08:00'
  notes: 已对照原文 l@ke 题核对：help() 后输入 __main__ 在 DATA 段泄露 key 变量与 FILE 路径，PoC 与原文一致；无来源泄漏
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak/
draft: false
kb_aliases:
- help("__main__") 泄露
- __main__ 帮助 DATA 段
- pydoc 模块内省泄露密钥
- 长度 6 pyjail help
---

## 一句话结论

即使 eval 沙箱把输入长度限制到 6 个字符，`help()` 仍可进入内置帮助系统；在 `help>` 提示符下输入 `__main__`，pydoc 会为该模块生成帮助页，其中 DATA 段逐条打印模块全局变量的 `名字 = repr(值)`，包括存放后门密钥、变量名被随机化混淆的模块级变量，FILE 段还会泄露脚本路径——密钥由此泄露，可拿去打开无长度限制的后门 eval。

## 原理

- help utility 接受模块/关键字/主题名；`__main__` 是正在运行的脚本模块，已在 `sys.modules` 中，pydoc 可以直接对它做内省并渲染帮助页。
- 帮助页的 DATA 段由模块 `__dict__` 里非函数、非类、非模块的对象生成，按 `name = repr(value)` 的形式逐条输出；函数与类分别归入 FUNCTIONS 段。密钥只要以普通模块级变量保存，就会原样出现在 DATA 段。
- 变量名混淆（把保存密钥的变量改名为带随机后缀的名字）只能阻止攻击者「按名字猜」，阻止不了 pydoc 遍历整个命名空间：名字和值会一起被打印出来。本地源码里看到的占位值不代表远端真实值，必须以远端帮助页输出为准。
- 内省发生在 pydoc 进程逻辑里，与 eval 的长度校验无关：`help()` 只有 6 个字符，第二段输入 `__main__` 是输入给 help utility 的主题名，不受原沙箱长度限制。
- 边界：需要能交互进入 help utility（stdin 可读）；Python 3.x 上该行为一致（原文在 3.10 上验证）；帮助页可能分页，但不影响读取 DATA 段，翻页后能看到完整内容。

## 触发条件

- eval 沙箱保留完整 builtins（help 可用），长度上限极短（本例 ≤6），但允许交互式二次输入。
- 程序把后门密钥存放在与 eval 同一模块的全局变量中，且存在一个调用者可见的后门入口要求提交该密钥。
- 服务暴露交互式 stdin（nc/pty）。

## 利用步骤

1. 在主菜单选择进入受限 eval 的功能，提交 `help()`（6 字符，满足 ≤6）。
2. 在 `help>` 提示符下输入 `__main__`。
3. 在输出的 DATA 段中找到形如 `key_<随机十六进制> = '<32 位值>'` 的行，记录变量值与 FILE 段泄露的脚本路径。
4. 重新连接，选择后门功能并提交该密钥；通过校验后获得无长度限制的 eval，提交任意表达式（如 `__import__('os').system('sh')`）拿 shell 读 flag。

## PoC

```
> 1
> help()
help> __main__
Help on module __main__:
...
FUNCTIONS
    backdoor()
    func()
DATA
    __annotations__ = {}
    input_data = '1'
    key_9d38ee7f31d6126d = '<32 位密钥>'
FILE
    /home/ctf/server.py
--More--
```

## 变体与关联

- 同类「从短表达式泄露模块命名空间」的手法：`globals()`（9 字符）直接返回整个全局字典，见 binary-pwn-sandbox-escape-pyjail-globals-leak-module-secret；`dir()` 只给名字不给值，配合受限取值也可用。
- `help()` 的另一个用法是借分页器 `!` 执行命令，见 binary-pwn-sandbox-escape-pyjail-help-pydoc-pager-command。
- FILE 段泄露的绝对路径还可用于确认部署目录、判断可写位置，与文件读取/写入类后续利用衔接。

## 检测与防御

- 不要把密钥、口令等秘密放在与不可信 eval 同一模块的全局作用域；密钥应存放于后端存储/环境隔离之外。
- 沙箱移除 help 等内省内置，或使用 AST 白名单代替 eval+黑名单。
- 变量名混淆不是防护手段；对帮助系统输出做审计或直接禁用交互式 help。
