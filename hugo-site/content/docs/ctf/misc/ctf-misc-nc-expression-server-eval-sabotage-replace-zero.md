---
id: ctf-misc-nc-expression-server-eval-sabotage-replace-zero
title: nc 算式答题服务夹带恶意子表达式：eval 前用字符串替换把 __import__('time').sleep(100)、os.system('find ~')、exit()、ANSI 清屏 print 换成 0 再求值
type: scenario
domain: ctf
path: ctf/misc
technique: nc-expression-server-eval-sabotage-replace-zero
tags:
- ctf
- misc
- python
- eval
- socket
- automation
- sanitize
- nc
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1413
  verified_at: '2026-12-20T07:53:32+08:00'
  notes: 已对照原文代码与截图核对替换片段与第 99/100/101 轮输出；HOST 已占位化。
url: /docs/ctf/misc/ctf-misc-nc-expression-server-eval-sabotage-replace-zero/
draft: false
kb_aliases:
- nc 算式自动答题
- eval 前替换 sleep
- 表达式夹带 os.system
- 30 秒 100 道计算题
- __import__('time').sleep 替换为 0
- 服务端恶意表达式
---

## 一句话结论

用脚本连上 nc 算术答题服务后：前半段是普通算式，服务器从约第 50 题起在算式里夹带破坏性子表达式——`__import__('time').sleep(100)`（拖超时）、`__import__('os').system('find ~')`、`exit()`（直接退出脚本）、以及 `print('\x1b\x5b\x33\x3b\x4a\x1b\x5b\x48\x1b\x5b\x32\x4a')`（清屏转义）——解法是在 `eval` 前先做字符串级 `replace(恶意片段, '0')`，让这些片段退化成 0 再按正常算式求值并回传。

## 原理

- **题型**：题目要求 nc 连接后，在限时内（原文 30 秒内 100 道）计算服务器发来的算式并把结果发回。
- **为什么要写脚本**：30 秒 100 道手算不可能，必须用 socket 循环 `recv → 计算 → send`。
- **服务器的干扰设计**：从第 50 道题之后，表达式开始「不正规」——把正常数字挖掉换成函数调用，例如
  `((92>>114)+int(int(__import__('time').sleep(100)!=71)>=2)^((18+1)^int(4<=(__import__('time').sleep(100)!=8))))`
  以及 `(((13&int(exit()==17))*int(18>=35))&int((65>>int(9==exit()))>>(28&101)))`。
  这些子表达式若被直接 `eval`：`sleep(100)` 会让客户端阻塞超时；`os.system('find ~')` 触发本地命令；`exit()` 结束脚本进程；`print('\x1b...')` 输出 ANSI 清屏/光标归位序列干扰终端阅读（或让后续输出被清掉）。
- **为什么替换为 0 可行**：这些函数调用的返回值被放在 `int(...)`、`==` 或布尔比较里，整体只是算式的「一个操作数」；把整段调用文本替换成字面量 `0` 后，表达式恢复为合法的整数算术表达式，AST/语义仍合法，`eval` 得到确定结果。例如 `int(0!=71)`、`int(0==17)` 都合法；把 `exit()` 换成 `0` 后 `int(9==0)` 为 0。
- **观察到的替换效果（原文截图）**：第 99 轮原表达式替换后算出 `19`；第 100 轮替换后算出 `0`；第 101 轮服务器发来 `flag{'Life_1s_sh0rt_use_PYTHON'*1000}`。
- **前提**：干扰片段是固定字面量、字符串级替换能精确命中；如果服务端随机化调用写法，就要用 AST 白名单或自写安全求值器。

## 触发条件

- CTF 交互题：nc 服务端发送 expresssion 要求限时回传结果。
- 表达式在若干轮之后混入函数调用等副作用片段（休眠、命令执行、退出、终端转义）。
- 客户端用 Python `eval` 计算；可用 socket 脚本代替手工。

## 利用步骤

1. 手工 nc 观察几轮：记录表达式格式、每轮 recv 大小、是否限时（原文 30 秒 100 道）。
2. 写 Python 脚本用 socket 连接，循环 `recv → 处理 → send`。
3. 对每个收到的表达式字符串，先按已知恶意片段做整体替换：
   - `__import__('time').sleep(100)` → `0`
   - `__import__('os').system('find ~')` → `0`
   - `exit()` → `0`
   - `print('\x1b\x5b\x33\x3b\x4a\x1b\x5b\x48\x1b\x5b\x32\x4a')` → `0`
4. `eval(替换后的表达式)`，把 `str(结果)+'\n'` 编码发回。
5. 持续到收到包含 `flag{...}` 的响应（原文第 101 轮），保存输出。

## PoC

原文脚本（Python 2.7，精简）：

```python
# -*- coding: UTF-8 -*-
from socket import *
HOST = '<server-ip>'
PORT = <port>
sock = socket.socket()
sock.connect((HOST, PORT))

def RRR(shizi):
    xxxx = str(shizi)
    xxxx = xxxx.replace(r"__import__('time').sleep(100)", '0')
    xxxx = xxxx.replace(r"__import__('os').system('find ~')", '0')
    xxxx = xxxx.replace(r"exit()", '0')
    xxxx = xxxx.replace(r"print('\x1b\x5b\x33\x3b\x4a\x1b\x5b\x48\x1b\x5b\x32\x4a')", '0')
    t = str(eval(xxxx)) + '\n'
    return t.encode(encoding='utf-8')

sock.recv(1024)
while True:
    szBuf = sock.recv(1024)
    sock.send(RRR(szBuf))
```

替换示例（原文输出）：

```text
# 第 99 轮
原式: ((92>>114)+int(int(__import__('time').sleep(100)!=71)>=2)^((18+1)^int(4<=(__import__('time').sleep(100)!=8))))
置换: ((92>>114)+int(int(0!=71)>=2)^((18+1)^int(4<=(0!=8))))
结果: 19

# 第 100 轮
原式: (((13&int(exit()==17))*int(18>=35))&int((65>>int(9==exit()))>>(28&101)))
置换: (((13&int(0==17))*int(18>=35))&int((65>>int(9==0))>>(28&101)))
结果: 0

# 第 101 轮：服务器回显 flag{'Life_1s_sh0rt_use_PYTHON'*1000}
```

## 变体与关联

- 更稳的求值方式：用 Python `ast.parse` 后只允许 `BinOp/UnaryOp/Compare/BoolOp/Constant` 节点并自行求值（或 `eval(expr, {"__builtins__": {}}, {})`），避免字符串替换被绕过。
- 同类的「服务端下发表达式/代码」场景见表达式注入/沙箱类卡；本卡的关键是**先识别并置零副作用片段，再求值**。
- 变体：干扰片段可能藏在字符串拼接、换行、unicode 转义里；可先做 `eval` 前打印再替换；也可用 `subprocess` 分进程 `eval` 并设超时兜底。

## 检测与防御

- 这是 CTF 解题技巧；若要实现类似交互服务，干扰片段应用随机化或白名单 AST 校验，而非固定字面量。
- 自己写客户端时：不要在不可信表达式上裸 `eval`；优先 AST 白名单求值，限时并做超时保护（防止 sleep）。
