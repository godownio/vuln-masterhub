---
id: web-generic-sqli-waf-comment-form-gap-newline-bypass
title: WAF 注释变体过滤缺口：只拦 %23%0a 时改用 %2d%2d%0a（-- 加换行）拆分关键字绕过 SQL 注入检测
type: scenario
domain: web
path: web/generic/sqli
technique: waf-comment-form-gap-newline-bypass
tags:
- web
- sqli
- waf-bypass
- comment
- encoding
- keyword-mutation
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:41:17+08:00'
  notes: 已对照原文文字核对：过滤了 %23%0a 却不过滤 %2d%2d%0a、八成的 WAF 会被 %23%0a 绕过均与原文一致；该节原文为经验总结、无截图，PoC 为按原文描述复原的结构示意（卡内已注明），confidence=low 保持；未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-waf-comment-form-gap-newline-bypass/
draft: false
kb_aliases:
- 正则逃逸大法
- '%23%0a 被拦换 %2d%2d%0a'
- 注释符变体绕过
- --%0a 注释拆分
- 注释编码替换绕过 WAF
---

## 一句话结论

很多 WAF 对「注释 + 换行拆分关键字」的过滤只覆盖了一种写法（如 `%23%0a`），却漏掉等价的 `%2d%2d%0a`（`--` 加换行）；当 `#`+换行 形式被拦时，改用 `--`+换行 注释即可继续拆分关键字绕过注入检测。

## 原理

- 原文（作者称之为「正则逃逸大法」）：不少 WAF 在过滤新姿势时很「一根筋」，例如过滤了 `%23%0a`（`#` + 换行）却不过滤 `%2d%2d%0a`（`--` + 换行）；作者并称八成的 WAF 都会被 `%23%0a` 绕过。
- MySQL 中 `#` 与 `--`（后接空白/控制字符）都是行注释，换行结束注释：`union%23%0a select` 与 `union%2d%2d%0a select`（`--` 后紧跟换行，满足 `--` 后需空白的要求）都等价于 `union` 换行 `select`。
- 若 WAF 的黑名单只精确匹配 `%23%0a` 这类单一编码串，换成等价的 `--` 注释形式即可绕过。
- 本质：注释语法有多种等价形式，WAF 的过滤覆盖不全（正则匹配缺口）。
- 原文该节为经验总结，未给出具体 WAF 名称/版本与截图，confidence 记 low。

## 触发条件

- 目标为 MySQL，存在可回显或可观察的 SQL 注入点。
- WAF 对「注释 + 换行」拆分关键字的写法过滤不完整（只覆盖 `%23%0a` 等单一形态）。
- 能发送 `%2d%2d%0a` 等 URL 编码字符。

## 利用步骤

1. 确认用 `%23%0a` 拆分关键字的 payload 被 WAF 拦截。
2. 换成 `%2d%2d%0a`（`--` 后紧跟换行）的等价写法。
3. 若仍被拦，继续尝试其他注释等价形式（`--%20`、`--+`、`%23%0d%0a` 等）。

## PoC

```text
union%23%0aselect        # # + 换行：被 WAF 拦截
union%2d%2d%0aselect     # -- + 换行：等价形式，可能放行
```

（按原文描述复原的结构示意，非原文实测截图。）

## 变体与关联

- 变体：`--%20`、`--+`、`/*...*/`、`%23%0d%0a` 等其他注释等价形式；也可与大小写、编码等组合。
- 关联：[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]（`%23%0a` 拆分 CONCAT/CASE 的 tamper）、[[web-generic-sqli-waf-newline-keyword-split-hex]]（关键字中插 `%0a` 拆正则）、[[web-generic-sqli-libinjection-eol-comment-encoded-newline-fingerprint-bypass]]（`-- %a%0a` 编码换行）。
- 边界：依赖 WAF 规则只覆盖单一注释写法；WAF 若对所有注释形式统一归一化则失效。

## 检测与防御

- WAF/网关：对 `#`、`--`、`/**/` 等所有注释形式统一归一化后再做关键字检测。
- 服务端：参数化查询，避免拼接。
- 检测特征：参数中出现 `--%0a`、`%23%0a` 等注释+换行组合并与 SQL 关键字混排。
