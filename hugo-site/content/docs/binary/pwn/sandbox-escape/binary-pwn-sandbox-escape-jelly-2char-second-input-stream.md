---
id: binary-pwn-sandbox-escape-jelly-2char-second-input-stream
title: Jelly 语言 jail 的两位输入限制绕过：ɠ 读行 + v 求值打开第二输入流，再用 Ɠ 执行任意代码
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: jelly-esolang-2char-input-second-input-stream-eval
tags:
- jelly
- esolang
- sandbox-escape
- second-input-channel
- stdin
- eval
- length-limit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1129
  verified_at: '2026-12-13T07:16:02+08:00'
  notes: 已通读原文并逐张核对23图；图10 atom语义表与图11 gv到G读flag链一致；已修正被禁候选表述为G V OeV三个被禁剩v可用
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-jelly-2char-second-input-stream/
draft: false
kb_aliases:
- jellyjail
- Jelly 语言 jail
- ɠv 二次输入流
- esolang jail
- 两字符限制绕过
---

## 一句话结论

当以 Jelly（jellylanguage）解释器执行用户程序、但只取 `input()[:2]` 并对这 2 个字符做黑名单检查时，长度与黑名单只约束了第一行：用未被禁的 `ɠ`（从 STDIN 读一行）配合 `v`（求值 atom）即可读取并求值第二行 Jelly 程序，而第二行不经过任何检查；在其中再用被禁的 `Ɠ`（读行并求值）即可直接执行任意 Python 代码并读 flag。

## 原理

- 题目结构是 `inp = input()[:2]`、字符黑名单（本例 `0123456789ỌŒƓVÐ¡`）后调用 `jelly_eval(inp, [])`。截断与黑名单只作用于外层读到的第一行前两个字符。
- Jelly 解释器本身仍持有进程的 STDIN，其 atom 里有读入原语：`Ɠ` 读一行并求值、`ƈ` 读一个字符、`ɠ` 读一行。`Ɠ` 在黑名单里，但 `ɠ` 不在；再把读到的字符串交给求值 atom `v`，就得到“读下一行并当作 Jelly 程序执行”的等价能力（文中在 Jelly 源码里全局搜 eval 得到 `Ɠ V v ŒV` 四个候选，其中 `Ɠ`、`V`、`ŒV` 三个因含黑名单字符被禁，剩 `v` 可用）。
- 第二行及之后由解释器直接消费，不再经过外层长度/黑名单检查，因此第一行被禁的 `Ɠ` 可以在这时使用；`Ɠ` 读入并求值的行可直接写 Python 代码（本例 `print(open('flag.txt').read())`），拿到 flag。
- 本质与 pyjail 的 `eval(input())`／`help()` 二次输入通道相同：校验只覆盖“第一次提交”，而解释器保留了对 STDIN 的读取能力，校验与执行通道不一致。
- 边界：依赖 Jelly 解释器版本中 `ɠ`、`v`、`Ɠ` 的语义（老版本或改写过的解释器可能不同）；若外层一次性读走全部 stdin 后关闭，或解释器运行在无 stdin 的沙箱，则链不成立。

## 触发条件

- 服务用 jellylanguage 的 `jelly_eval`（或同类 esolang 解释器）执行用户输入，且只对第一行输入做截断和字符黑名单。
- 黑名单没有禁掉 `ɠ`（读行）与 `v`（求值）的组合，或存在其它“读 stdin + 求值”的 atom 组合。
- 进程 STDIN 保持连接，允许交互式追加输入。
- 解释器所在进程对目标文件有读权限。

## 利用步骤

1. 识别解释器与输入处理：`input()[:2]` + 黑名单 + `jelly_eval`，确认 `ɠ`、`v` 不在黑名单。
2. 第一行提交 `ɠv`：`ɠ` 读下一行，`v` 把它作为 Jelly 程序求值。
3. 第二行提交 `Ɠ`（第一行被禁、第二行不受检）：读下一行并求值。
4. 第三行提交目标 Python 代码，例如 `print(open('flag.txt').read())`，读取 flag；需要 shell 时执行 `__import__('os').system('sh')`。
5. 若 `Ɠ` 的求值语义与预期不符，可继续用 `ɠv` 链把后续每一行都当作 Jelly 程序求值，或用 `ƈ` 逐字符构造程序。

## PoC

```text
# 交互序列（第一行受 2 字符 + 黑名单限制，后续行不受检）
ɠv
Ɠ
print(open('flag.txt').read())
# → 输出 flag
```

## 变体与关联

- 其它 esolang 的同类原语：任何“读一行/读全部 stdin”与“把字符串当程序求值”atom 的组合，都可充当二次输入通道。
- 若 `ɠ` 也被禁，考虑 `ƈ`（读单字符）多次读取拼出程序、或利用其它隐式读入（命令行参数、环境变量）。
- 关联：[[binary-pwn-sandbox-escape-python-recursive-input-length-limit-bypass]]（pyjail 中递归 `input()` 绕过长度限制）、[[binary-pwn-sandbox-escape-pyjail-help-pydoc-pager-command]]（help/pager 二次通道）；本条是 esolang 解释器场景的同构手法。
- 边界：解释器若禁用了全部 stdin 读取 atom、或在求值前把 stdin 读空关闭，本手法失效。

## 检测与防御

- 检测：审计 esolang jail 是否只校验外层截断后的输入；监控第一行极短（1–2 字符）后紧跟多行程序输入的会话；关注 `ɠ`/`v`/`Ɠ` 等读入与求值 atom 的组合。
- 修复：在执行前一次性读完全部输入并关闭 stdin，使解释器无法再读；对完整程序做语义/AST 级白名单，而不是只检查第一行字符；禁用读 STDIN 类 atom。
- 加固：解释器运行在无敏感文件、无网络的低权限子进程中，配合 seccomp/容器隔离。
