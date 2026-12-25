---
id: web-python-regex-match-newline-blacklist-bypass
title: re.match 关键词黑名单未开 DOTALL：换行把 union/select 放到第二行即绕过（对比 re.search）
type: scenario
domain: web
path: web/python
technique: python-regex-match-dotall-newline-keyword-filter-bypass
tags:
- web
- python
- regex
- waf-bypass
- blacklist
- sqli
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:31:56+08:00'
  notes: 已对照原文代码与实测输出True/True/True/False/True/True核对：re.match无DOTALL时换行绕过、re.search与DOTALL修复对比均一致
url: /docs/web/python/web-python-regex-match-newline-blacklist-bypass/
draft: false
kb_aliases:
- re.match 换行绕过
- re.DOTALL
- 正则关键词黑名单绕过
- SQLi 关键词过滤绕过
- re.match 与 re.search 差异
- 正则过滤绕过
---

## 一句话结论

用 `re.match` 实现关键词黑名单（如 `re.compile(r".*(union)|(select).*")`）且未加 `re.DOTALL` 时，`re.match` 只从字符串开头匹配、`.` 默认不匹配换行；把危险关键词放到第二行（payload 前加 `\n`）即可让 `.*(union)` 无法跨越换行、`(select).*` 又不从开头命中，过滤函数返回 False 放行——而同样输入在 `re.search`（全串扫描）或 `re.match(..., re.DOTALL)` 下都会被拦截。

## 原理

- **`re.match` 的锚定语义**：`re.match(pattern, s)` 只尝试从 `s[0]` 开始匹配（锚定在开头），不是全串搜索；很多"关键词过滤"误以为它会扫描整个字符串。
- **`.` 不匹配换行**：默认模式下 `.` 匹配除 `\n` 外的任意字符；`re.MULTILINE` 只改变 `^`/`$` 的语义（每行首尾），**不会**让 `.` 匹配换行，必须用 `re.DOTALL`（`re.S`）。
- **具体失效过程**：pattern `.*(union)|(select).*` 有两个分支——`.*(union)` 需要从开头用 `.*` 跨到 `union` 处；输入 `"xxxasd\nunion ASDSDFF"` 中 `union` 在换行之后，`.` 无法跨过 `\n`，第一分支失败；第二分支 `(select).*` 要求开头就是 `select`，也不成立 → `re.match` 返回 None，过滤放行。
- **对比验证**（原文输出）：同一输入 `re.search` 返回 True（可在换行后重新开始匹配）、`re.match` 返回 False（被绕过）、`re.match(..., re.DOTALL)` 返回 True（修复）。
- **为什么危害大**：这类过滤常被当作 WAF/SQLi 黑名单的唯一防线；绕过它等于让下游的注入/命令拼接直接面对原始输入。换行在多数 HTTP 位置（POST body、部分 header/参数编码）都能带入。
- **延伸**：`re.fullmatch` 同样受 `.` 语义影响；若 pattern 只写了单个关键词、未用 `.*`，`re.match` 连普通位置的关键词都匹配不到（过滤形同虚设）。

## 触发条件

- 应用/网关用 Python `re.match`（或 `re.fullmatch`）做危险关键词黑名单，且未开启 `re.DOTALL`。
- pattern 依赖 `.` 跨行（`.*keyword` 形式），或未考虑锚定语义。
- 输入通道允许带换行（`\n`、`%0a`、多行 body 等）。

## 利用步骤

1. 探测过滤实现：输入含关键词的字符串看是否被拦截；再测试关键词前加换行（`%0aunion select...`）或分段（第一行无害、第二行关键词）是否放行。
2. 判定差异：若"`xxx union`"被拦而"`xxx\nunion`"放行，即命中 `re.match` 无 DOTALL 的绕过。
3. 在注入 payload 中先用换行/多行包裹再拼接危险语句（如 SQLi 的 `\nunion select`），越过黑名单进入下游 sink。
4. 若下游是 SQL 拼接，用换行分隔不影响 SQL 语法（空白等价），可在同一语句内继续注入。

## PoC

```python
import re

pattern = re.compile(r".*(union)|(select).*")
test = "xxxasd \nunion ASDSDFF"

print(bool(re.search(pattern, test)))            # True  —— 全串扫描会拦截
print(bool(re.match(pattern, test)))             # False —— 换行使 match 过滤失效
print(bool(re.match(pattern, test, re.DOTALL)))  # True  —— 修复：DOTALL 让 . 跨行
# 原文实测输出依次为 True / True（search 两例）/ True / False / True / True
```

```text
利用：GET/POST 参数 "x\nunion select ..."，黑名单 re.match 返回 None → 放行；
下游 SQL 拼接对换行视作空白，注入语句照常生效。
```

## 变体与关联

- 变体：`re.match` + 未处理大小写（无 `re.I`）可用大小写变形绕过；`re.fullmatch` 同理；只写了分支错位 pattern（如 `re.compile("union|select")` 配 `re.match`）则几乎只能匹配开头。
- 关联：其他正则/WAF 过滤绕过思路见 [[web-generic-auth-weaver-e9-islogin-xsslist-regex-bypass]]、[[web-generic-sqli-prefix-regex-cross-param-comment-union-limit]]；本条聚焦 Python `re.match`/`.` 语义差异。
- 边界：过滤方改用 `re.search` + `re.DOTALL` + `re.I`、或做规范化（去空白/去换行/词法分析）、或改用参数化查询白名单时，换行绕过失效。

## 检测与防御

- 代码层：关键词黑名单是错误防线——SQL 用参数化查询、命令用参数数组；确需正则时用 `re.search`/`re.fullmatch` 并显式处理 `re.DOTALL`、`re.MULTILINE`、`re.I` 语义，对输入先做规范化（去换行/折叠空白）。
- 检测：审计 `re.match(`/`re.fullmatch(` 用于安全过滤的调用点；渗透时用换行、大小写、编码变形探测过滤一致性。
- 响应：统一在入口做规范化与多编码解码后再校验，避免"同一输入在过滤层与执行层解析不一致"。
