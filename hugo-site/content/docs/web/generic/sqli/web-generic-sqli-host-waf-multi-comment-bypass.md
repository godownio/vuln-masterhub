---
id: web-generic-sqli-host-waf-multi-comment-bypass
title: 主机类 WAF 单注释解析缺陷：关键字间单个 /**/ 被拦时连写多个 /**/（/**//**/）即可绕过 SQL 注入检测
type: scenario
domain: web
path: web/generic/sqli
technique: host-waf-multi-comment-bypass
tags:
- web
- sqli
- waf-bypass
- comment
- inline-comment
- parser-differential
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:41:12+08:00'
  notes: 已对照原文文字核对：单个 /**/ 分隔关键字的 payload 被拦、/**/ 多于 1 个（/**//**/ 及以上）即可绕过与原文一致；原文截图未下载、被拦 payload 形态不明，confidence=low 保持；未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-host-waf-multi-comment-bypass/
draft: false
kb_aliases:
- /**//**/ 绕过
- 多个注释绕过 WAF
- 连续注释绕过
- 主机 WAF 多注释绕过
- 多注释分隔关键字
- 注释解析差异绕过
---

## 一句话结论

原文案例中，某主机 WAF 能拦住用单个 `/**/` 分隔关键字的 payload，但在关键字间连写多个 `/**/`（`/**//**/` 及以上）时即被绕过：MySQL 把连续注释当作空白、SQL 语义不变，而 WAF 只匹配/剥离了单个注释。

## 原理

- **MySQL 侧**：`/**/` 在 MySQL 中是空白分隔符，连续多个 `/**/` 等价于一个空白（`union/**//**/select` 与 `union select` 同义）。
- **WAF 侧**：若 WAF 按「关键字 + 单个注释 + 关键字」匹配，或只剥离一次注释后再检测，连续多个注释就会让规则失配。
- **原文表述**：用一个 `/**/` 分隔关键字的 payload 被拦截，但 `/**/` 多于 1 个（即 `/**//**/` 及以上）就可以绕过。
- **本质**：WAF 的注释处理与数据库词法不一致（parser differential）。
- 原文两张截图未随文下载，被拦 payload 的具体形态与 WAF 版本不详，confidence 记 low。

## 触发条件

- 目标为 MySQL，存在可回显或可观察的 SQL 注入点。
- WAF 对关键字间用注释分隔的写法做了过滤（单个 `/**/` 形态被拦），但未把连续多个注释归一化处理。
- 攻击者可在关键字之间插入多个连续注释。

## 利用步骤

1. 用单个注释分隔关键字的 payload 探测，确认被拦（如 `union/**/select` 形态）。
2. 改为连续多个注释：`union/**//**/select`（或更多）。
3. 放行后按常规注入步骤取数。

## PoC

```text
union/**//**/select 1,2,3
```

（按原文文字复原的结构示意；原文截图未随文下载。）

## 变体与关联

- 变体：注释内容可换成等价的块注释串（如 `/*x*//*y*/`），或与换行、版本注释组合。
- 关联：[[web-generic-sqli-five-position-delimiter-fuzz-waf-bypass]]（逐位 fuzz 注释/分隔符组合）、[[web-generic-sqli-safedog-comment-parser-differential-regexp]]（注释组合 fuzz 拆关键字）、[[web-generic-sqli-yunsuo-versioned-comment-nested-keyword-split-bypass]]（版本注释拆关键字）。
- 边界：依赖 WAF 只处理单个注释的实现；WAF 若把所有块注释按空白统一归一化则失效。

## 检测与防御

- WAF/网关：把所有块注释按空白归一化后再匹配，不要只剥离一次注释。
- 服务端：参数化查询，避免拼接。
- 检测特征：关键字间出现连续多个 `/**/` 或等价块注释串。
