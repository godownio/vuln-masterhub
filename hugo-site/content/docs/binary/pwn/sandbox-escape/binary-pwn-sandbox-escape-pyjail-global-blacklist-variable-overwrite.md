---
id: binary-pwn-sandbox-escape-pyjail-global-blacklist-variable-overwrite
title: PyJail 过滤器与用户代码共享命名空间：先提交 black=[] 覆盖全局黑名单变量，后续多行 exec 恢复完整能力
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: pyjail-global-blacklist-variable-overwrite
tags:
- python
- pyjail
- sandbox-escape
- exec
- global-variable
- blacklist-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:40:00+08:00'
  notes: 已对照原文与21张截图核对；hard_jail源码黑名单为括号单双引号与@，长度50与isascii检查均与卡一致；black=[]后多行exec执行os.popen读env成功见截图；本地按同构jail模拟验证；与recursive-input长度卡共享全局改写思想但链不同判并列
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-pyjail-global-blacklist-variable-overwrite/
draft: false
kb_aliases:
- 黑名单变量覆盖
- black=[] 绕过
- 过滤器状态污染
- exec 全局变量覆盖
- 多行 pyjail 状态保持
---

## 一句话结论

当交互式 Python jail 把禁用字符/关键字存成**模块级可变列表**（如 `black=["(",")","\"","'","@"]`），又用 `exec(code)` 在**同一命名空间**执行用户输入时，用户可以先提交一行 `black=[]`：这一行本身不含任何被禁子串、能通过检查，却把黑名单清空；之后每次循环的 `for word in black` 遍历的是空列表，检查形同虚设，配合每次输入的长度上限分多行即可正常逃逸并执行任意代码。

## 原理

- **exec 的命名空间默认是当前作用域**：`exec(code)` 未显式传入 `globals`/`locals` 时，代码在当前模块的全局/局部命名空间中执行。循环里读的 `black` 与 exec 写入的 `black` 是同一个变量。
- **检查读的是可变状态**：`for word in black: if word in code: exit()` 每次迭代都重新读取 `black`；只要能在不触发检查的前提下改变它，后续输入就不再受限。
- **第一行 `black=[]` 为何能通过**：赋值语句文本 `black=[]` 不含黑名单里的 `(`、`)`、引号、`@`，且满足 ASCII 与长度限制；`exec` 把它当作普通赋值执行，模块全局的 `black` 被重新绑定为空列表。此后的循环读到空列表，任何 payload（含括号、引号、下划线）都放行。
- **多行输入共享状态**：这类 jail 用 `while True: input(); exec(code)` 循环，全局变量在两次输入之间持续存在，因此可以把逃逸拆成多步：先清空黑名单，再定义别名/导入模块，最后执行命令；每行都只需满足长度上限。
- 本质上与「过滤逻辑依赖可被同一执行环境修改的运行时状态」是同一类缺陷，等价变体包括覆盖检查函数、覆盖关键字列表的引用、污染 builtins 等。

## 触发条件

- 交互式 Python jail 使用 `exec`/`eval` 执行用户输入，且未隔离命名空间（未传独立的 globals dict）。
- 黑名单/禁用列表保存在模块级可变对象中（list/set/dict），并在每次检查时重新读取。
- 用户输入能进行赋值（exec 语句），且存在一行不含被禁子串的赋值写法（如 `black=[]`、`black[0:]=[]`、`black.clear` 加调用、`black=None`）。
- 输入按行循环执行，全局状态在行间保持；单行长度/字符限制不妨碍拆成多行。

## 利用步骤

1. 用 `show`/报错/源码提示获取 jail 源码，确认黑名单变量名、检查代码与 `exec` 的命名空间。
2. 构造一行只做赋值、不含任何被禁子串的输入（黑名单为括号/引号/`@` 时用 `black=[]`），确认其不触发 `exit`。
3. 第二行起正常构造链：如 `p=__import__("os").popen`、`print(p('env').read())`，或直接 `__import__("os").system("sh")`。
4. 若黑名单包含 `=`/`[` 等无法赋值的字符，改用不写字面量的变体（`globals().pop` 之外的方法、利用已有变量、`del black` 等）或先寻找其它可写状态。
5. 若每个进程只执行一次输入，本手法不成立，需回到单行绕过（chr 构造、编码等）。

## PoC

jail 源码形态（示意）：

```python
black = ["(", ")", "\"", "'", "@"]
while True:
    code = input(">>")
    if code == "show":
        print(open(__file__, "r").read()); continue
    if not code.isascii(): exit("Please input ascii")
    if len(code) > 50: exit("code too long")
    for word in black:
        if word in code: exit("hacker!!!")
    exec(code)
```

交互输入（三行依次提交）：

```text
black=[]
p=__import__("os").popen
print(p('env').read())
```

本地模拟验证：`black=[]` 行满足 ASCII/长度/黑名单检查后被执行，`black` 变为 `[]`，随后两行含括号与引号仍通过检查，成功执行 `os.popen('...').read()`。

## 变体与关联

- 变体：黑名单是 `set` 时用 `black=set()`；是函数时先重绑定 `check=lambda *a: True`；是 `__builtins__` 中的名字时用同法覆盖。
- 变体：`exec` 使用独立 `globals` 但用户仍可写入该 dict（如通过 `globals()` 暴露）时同理。
- 变体：不能用 `=` 时尝试 `black.clear` 的调用形态、`del black`、或先污染一个后续会被读取的全局（如覆盖 `input`、`len`、`exit`）。
- 关联：[[binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass]]（单行 token 过滤绕过）、[[binary-pwn-sandbox-escape-python-eval-filter-bypass]]（NFKC/海象表达式单行绕过）、[[binary-pwn-sandbox-escape-pyjail-subclass-traversal]]（拿到执行原语后的继承链逃逸）、[[binary-pwn-sandbox-escape-pyjail-short-builtins-chr-open-whitelist]]（chr 构造绕过字符限制）。
- 边界：过滤器改为每次从不可变常量或闭包副本读取、exec 使用隔离命名空间、每次输入启动新进程/新命名空间时，本手法失效。

## 检测与防御

- 检测：jail 输入中出现对过滤变量名的赋值/删除（`black=`、`del black`、`globals()[...]=`）；会话内前一行是纯赋值、后一行突然出现被禁子串；同一连接连续提交多段短代码。
- 防御：过滤器使用不可变副本并在每次检查时重建（`for word in tuple(BLACK):`）；exec 使用全新的受限 globals/locals（`exec(code, {"__builtins__": safe_builtins}, {})`）；不要在同一命名空间中保留可被用户改写的安全状态；对每段输入做 AST 校验并对照固定策略，而不是对照运行时可变列表；必要时每次交互重置进程。
