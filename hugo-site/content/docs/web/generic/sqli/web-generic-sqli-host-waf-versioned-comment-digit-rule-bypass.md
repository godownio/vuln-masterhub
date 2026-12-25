---
id: web-generic-sqli-host-waf-versioned-comment-digit-rule-bypass
title: 主机防护 WAF 版本注释数字规则绕过：union/*!23000select*/ —— 5 位版本号前两位 <50、第二位非 0、后三位为 0 即可绕过 union select/select from 拦截
type: scenario
domain: web
path: web/generic/sqli
technique: host-waf-versioned-comment-digit-rule-bypass
tags:
- web
- sqli
- mysql
- waf-bypass
- versioned-comment
- inline-comment
- fuzz
- keyword-mutation
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:40:57+08:00'
  notes: 已对照原文核对：5 位版本号规则（前两位数<50、第二位非0、后三位为0）、Bypass Payload 1' union/*!23000select*/user,password from users%23 与测试环境 Windows Server 2008+Apache+PHP+MySQL 均与原文一致；原文截图未下载，未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-host-waf-versioned-comment-digit-rule-bypass/
draft: false
kb_aliases:
- /*!23000select*/ 绕过
- 版本注释数字规则绕过
- 5 位版本号 fuzz 绕过 WAF
- union/*!23000select*/
- 主机防护 WAF 注入绕过
- 版本注释号 前两位小于 50
- 版本注释数字盲区
---

## 一句话结论

当某主机防护 WAF 拦截 `union select`、`select from` 组合时，把 select 藏进 MySQL 版本注释并调整 5 位版本号：原文 fuzz 得出 `/*!NNNNNselect*/` 的版本号满足「前两位 <50、第二位非 0、后三位为 0」（如 23000）即可绕过，`1' union/*!23000select*/user,password from users%23` 成功注入。

## 原理

- **版本注释**：MySQL 的 `/*!NNNNN content */` 在服务器版本 ≥ NNNNN 时执行 content，否则整体视为注释；WAF 通常不解析版本注释，或把它当普通注释跳过。
- **原文先确认拦截边界**：`union+select` 拦截、`select+from` 拦截、`union+from` 不拦截。
- **数字 fuzz 结论**：对 `/*!50000select*/` 的 5 位数字做 fuzz 后发现，版本号满足「前两位 <50、第二位 ≠0、后三位为 0」即可 bypass（如 23000：前两位 23<50、第二位 3≠0、后三位 000）；经典写法 `/*!50000select*/`（前两位为 50）不满足条件，会被拦截。
- **为什么 MySQL 仍执行**：23000 解释为 2.30.00，低于目标 MySQL 5.x 版本，版本注释内容 `select` 会被执行；`union/*!23000select*/user,password from users` 等价于 `union select user,password from users`，而 WAF 的 `union select` 规则因版本注释与数字的干扰未命中。
- **本质**：WAF 对版本注释内关键字的检测存在数字区间盲区（原文未说明成因）；作者强调「不是绕不过，只是不够细心」，即对版本号数字做 fuzz 是绕过关键。
- 原文测试环境：Windows Server 2008 + Apache + PHP + MySQL（WAF 与 MySQL 具体版本未标注）。

## 触发条件

- 目标为 MySQL（版本注释语法成立），存在可回显或可观察的 SQL 注入点。
- WAF 拦截 `union select`、`select from` 等相邻组合，而 `union from` 不拦截（原文该主机防护 WAF 的行为）。
- 所用版本注释号低于目标 MySQL 版本（23000 = 2.30.00，5.x 可执行）。
- 若该数字被拦，可继续 fuzz 其他满足规则的 5 位版本号。

## 利用步骤

1. 探测 WAF：确认 `union+select` 拦截、`select+from` 拦截、`union+from` 不拦截。
2. 用 `union/*!23000select*/` 拆开 union 与 select（版本号按「前两位<50、第二位非0、后三位为0」选取）。
3. 拼接取数：`1' union/*!23000select*/user,password from users%23`。
4. 被拦时继续 fuzz 5 位版本号，或换其他等价写法。

## PoC

```text
1' union/*!23000select*/user,password from users%23
```

（原文 Bypass Payload；原文以截图展示回显，截图未随文下载。）

## 变体与关联

- 变体：`/*!23000select*/` 中的版本号可按数字规则替换；`/*!NNNNNselect*/` 同样可与其他关键字变形组合。
- 关联：[[web-generic-sqli-safedog-version-comment-filler-from-dot-bypass]]（`/*!60000…*/` 填充版本注释拆关键字，号高于目标版本使内容不执行、仅作分隔）、[[web-generic-sqli-safedog-comment-parser-differential-regexp]]（`/*!50441select*/` 版本注释 + 注释组合 fuzz）、[[web-generic-sqli-safedog-ord-boolean-user-variable-function-bypass]]（`/*!union*/` 可执行注释）、[[web-generic-sqli-yunsuo-versioned-comment-nested-keyword-split-bypass]]（嵌套版本注释拆分关键字）。
- 边界：依赖该 WAF 对版本注释数字的具体实现；换 WAF 产品或版本需重新 fuzz；原文未解释该数字规则成因。

## 检测与防御

- WAF/网关：对 `/*!` 版本注释做解析/归一化后再做关键字检测，不要只按「union select」字面相邻匹配；对版本注释包裹的关键字直接告警。
- 服务端：参数化查询，避免拼接。
- 检测特征：参数中出现 `/*!` 后跟 5 位数字与 SQL 关键字（如 `/*!23000select*/`）、`union/*!` 结构。
