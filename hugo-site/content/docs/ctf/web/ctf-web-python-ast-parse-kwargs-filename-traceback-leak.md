---
id: ctf-web-python-ast-parse-kwargs-filename-traceback-leak
title: ast.parse(**request.json) 可控 filename：把语法错误行号对齐到 secret.py 的 flag 行，用 traceback 带出源码
type: scenario
domain: ctf
path: ctf/web
technique: ast-parse-kwargs-filename-traceback-leak
tags:
- ctf
- web
- python
- flask
- ast
- traceback
- info-leak
- filename
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T13:13:25+08:00'
  notes: 已对照原文与8图核对：ast.parse(**request.json)可控filename（图4文档参数）、5个换行+非法token对齐第6行、图5 traceback带出secret.py第6行FLAG赋值源码均一致；验证中修正原卡“print(FLAG)为第6行”的表述为“FLAG赋值行为第6行”（以图5为准）；无来源URL泄漏；CTF题无版本
url: /docs/ctf/web/ctf-web-python-ast-parse-kwargs-filename-traceback-leak/
draft: false
kb_aliases:
- ast.parse 参数注入
- ast.parse filename 泄露
- SyntaxError traceback 读文件
- secret.py 行号对齐
- 换行符对齐报错行
- traceback.format_exc 信息泄露
---

## 一句话结论

Flask 校验接口把 `request.json` 整个展开成 `ast.parse(**request.json)` 的 kwargs，攻击者因此可以传入 `filename` 参数；把 filename 指向同目录的 `secret.py`，再让 source 的语法错误恰好落在 flag 所在行（如第 6 行），`traceback.format_exc()` 返回的报错就会通过 linecache 读出并显示 `secret.py` 第 6 行的源码，从而直接泄露 flag。

## 原理

- **kwargs 注入**：`ast.parse(source, filename='<unknown>', mode='exec', ...)` 的参数名就是 JSON 的键。`ast.parse(**request.json)` 等价于把客户端提供的任意键值直接作为解析参数，`filename` 未被固定。
- **filename 参与错误定位**：ast.parse 内部用该 filename 调用 compile；发生 SyntaxError 时，异常对象记录 `(filename, lineno, offset, text)`。CPython 在构造 SyntaxError 文本时用 `linecache.getline(filename, lineno)` 读取该文件对应行作为“出错源码行”。
- **linecache 是文件读取点**：linecache 按传入的 filename 打开文件（相对路径从进程工作目录解析）。filename 指向 `secret.py` 且该文件存在时，第 N 行会从真实文件读取，而不是从攻击者 source 读取。
- **行号对齐**：SyntaxError 的 lineno 由 source 中的换行数量决定；source 为 5 个换行再接一个非法 token，非法 token 位于第 6 行，报错行号即 6。目标 secret.py 中 `FLAG = "..."` 赋值行恰好是第 6 行（原文图 05 的 traceback 显示的即该行），于是 traceback 把该行原文（含 flag）当作“出错源码”回显。
- **为什么不用 import**：全程只发生 ast.parse/linecache 的文件读取，不会执行 secret.py；即便 secret.py 顶部有副作用也不受影响。
- **回显条件**：应用把 `traceback.format_exc()` 直接放进 JSON 响应；若只返回“语法错误”而不带堆栈/源码行，则此链失效。

## 触发条件

- 端点把用户可控 JSON 作为 kwargs 传给 `ast.parse`/`compile`，且可控制 `filename`；
- 目标文件（如 `secret.py`）位于应用工作目录下，且应用进程可读；
- 应用向用户回显完整 traceback（含出错源码行）；
- 攻击者知道目标文件的行内容布局（行号 = 换行数 + 1）。

## 利用步骤

1. 找到把 JSON 展开为 AST 解析参数的接口（示例为 `POST /check`，`ast.parse(**request.json)`）。
2. 用 `{"source":"x\n:"}` 之类触发报错，确认响应包含 `traceback.format_exc()` 且显示 filename 与行号。
3. 构造 `source` 为 N-1 个换行加一个非法 token，使 SyntaxError 落在第 N 行；将 filename 设为目标文件（如 `secret.py`）。
4. 根据已知目标文件结构选择 N（示例 flag 在第 6 行）：`source="\n\n\n\n\n:"`。
5. 发送请求，响应的 traceback 中 `File "secret.py", line 6` 后的源码行即 flag；必要时调整 token 类型/位置或行号重试。

## PoC

```json
{
  "filename": "secret.py",
  "source": "\n\n\n\n\n:"
}
```

```http
POST /check HTTP/1.1
Content-Type: application/json

{"filename":"secret.py","source":"\n\n\n\n\n:"}
```

```text
# 原文响应 traceback 片段：
#   File "secret.py", line 6
#     <flag 所在行源码>
# SyntaxError: invalid syntax
```

## 变体与关联

- `compile(source, filename, "exec")`、`ast.literal_eval` 外层包装、任何接受 filename 参数的代码执行/解析 API 同理；`mode`、`type_comments` 等 kwargs 也可被注入。
- 同一技巧可读取任意可读文件：把 filename 换成 `/etc/passwd`、配置/密钥文件，按行号逐段读取（每次换行偏移一行）；敏感文件行数多时逐行枚举。
- 若应用不让传 filename，但仍回显 traceback，可尝试 `source` 中的文件名字面量、`# -*- coding:` cookie 等路径；若完全吞掉异常则不可用。
- 与 SSTI/代码注入不同：本链不执行用户代码，只滥用解析器的错误展示路径。

## 检测与防御

- 只把 `source` 显式取出传给 `ast.parse(source)`，不要 `**request.json`；对参数名做白名单。
- 不向用户回显完整 traceback（统一错误消息，堆栈写日志）；生产环境关闭 debug。
- 敏感文件不应放在应用工作目录可被进程读取的位置；以最小权限运行应用。
- 检测：`/check` 类接口出现 `filename` 或其他非预期键、source 含大量连续换行 + 单个非法 token、响应中出现陌生文件路径与源码行。
