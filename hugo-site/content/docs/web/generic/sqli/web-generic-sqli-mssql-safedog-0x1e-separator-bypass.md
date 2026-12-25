---
id: web-generic-sqli-mssql-safedog-0x1e-separator-bypass
title: 安全狗下的 MSSQL 注入：用 %1e（0x1E 记录分隔符）替代空格切分 or/=/函数名绕过规则
type: scenario
domain: web
path: web/generic/sqli
technique: mssql-safedog-0x1e-separator-bypass
tags:
- sqli
- mssql
- waf-bypass
- safedog
- control-character
- separator
- error-based
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V908
  verified_at: '2026-11-17T15:18:15+08:00'
  notes: 已对照原文与全部25张图核对：图24 HackBar 中 ID=1%1eor%1e1%3ddb_name()%1e-- 触发报错「在将 nvarchar 值 'LMSmini' 转换成数据类型 int 时失败」且源码显示 tblOpenScienceRequestNewID 数值型拼接，图25 ID=1%20or%201=1-- 返回大表数据，图23 为福某大学站点，均与原文一致；payload 逐字符 fuzz 得来、原文未解释机制，卡内 0x1E 分隔符机理为基于 fuzz 结果的合理推断，confidence medium 恰当。dedup：与按位取反/~、注释解析差异、版本注释等安全狗绕过卡机制不同（控制字符分隔符），dedup_review 成立，非重复。未验证点：PoC 未复现；原文无受影响版本，未设 versions。
url: /docs/web/generic/sqli/web-generic-sqli-mssql-safedog-0x1e-separator-bypass/
draft: false
kb_aliases:
- 安全狗 %1e 绕过
- 0x1E 分隔符注入
- '%1eor 绕过 WAF'
- 控制字符绕过安全狗
- db_name() 报错绕过
- ID=1%1eor%1e1%3ddb_name()%1e--
---

## 一句话结论

当 MSSQL 注入点被安全狗按「空格分隔的 `or`/`and` 加表达式」等关键字组合规则拦截时，把空格替换为 `%1e`（ASCII 0x1E 记录分隔符）即可让 WAF 的正则看不到完整关键字组合、而 SQL Server 词法器仍把 0x1E 当分隔符接受：`ID=1%1eor%1e1%3ddb_name()%1e--` 成功触发类型转换报错并回显库名；同一注入点上 `ID=1%20or%201=1--` 则直接爆出大量数据，说明该处 WAF 规则存在多处覆盖缺口。

## 原理

- **WAF 的匹配假设**：安全狗等基于正则/关键字的 WAF 通常按「关键字 + 空格 + 表达式」的形态识别注入（如 `or 1=1`、`or 1=db_name()`、`and 1=convert`）。它假定 token 之间用普通空格（0x20）分隔。
- **SQL Server 的分隔符集合**：T-SQL 词法分析把一批控制字符（制表 0x09、换行 0x0A、回车 0x0D、以及 0x0B/0x0C/0x1E 等 <=0x20 的控制字符）按空白/分隔符处理；URL 中的 `%1e` 被 Web 层解码后作为单字节 0x1E 进入 SQL 语句，`1<RS>or<RS>1=db_name()` 仍是合法表达式。
- **为什么能绕过**：WAF 在解码后的字符串里找不到「`or` 后跟 0x20 空格」的规则特征（`or` 前后都是 0x1E），因此不触发拦截；而数据库解析时 0x1E 与空格等价，语句照常执行。`%3d` 是 `=` 的 URL 编码，此处用于规避 WAF 对明文 `=` 的匹配，本身不影响语义。
- **报错通道**：`1=db_name()` 中 `db_name()` 返回 nvarchar，与整数 1 比较触发「在将 nvarchar 值 '<库名>' 转换成数据类型 int 时失败」，库名回显在错误页，说明该站开启了详细错误，可直接用报错注入继续取数。
- **同点其它缺口**：`ID=1%20or%201=1--` 未被拦截并爆出大量数据，说明该 WAF 在该参数上的规则并不覆盖最简单的恒真 OR，可用常规 union/报错继续利用。
- **手工 fuzz 方法**：对分隔符位置逐个字符 fuzz（`%09`、`%0a`、`%0b`、`%0c`、`%1e` 等）观察响应是否从拦截页变为正常 SQL 错误/数据页，是绕过此类 WAF 的通用办法。

## 触发条件

- 注入点后端为 SQL Server（或任何把 0x1E 等控制字符视为分隔符的数据库，需实测）。
- 前置 WAF（本例为安全狗）按空格分隔的关键字组合做正则匹配，且不会对控制字符做归一化。
- 参数位于可拼接表达式的上下文（本例 `ID=` 数值型）。
- 页面回显数据库错误或有可观察的布尔差异，用于确认 payload 生效。

## 利用步骤

1. 正常探测：`ID=1%20or%201=1--`，若返回大量数据，说明恒真 OR 未被拦，可直接注入。
2. 若被拦或需要执行函数，改用控制字符分隔：`ID=1%1eor%1e1%3ddb_name()%1e--`，观察错误页是否回显库名（nvarchar 转 int 失败）。
3. 继续用同一分隔符替换空格构造取值语句，例如 `1%1eor%1e1=(select%1etop%1e1%1eUserPwd%1efrom%1eUsers)%1e--`（视 WAF 规则调整 0x1E 与 %20 混用）。
4. 也可回到普通空格形态验证其它绕过点（大小写、注释、编码），选择最稳定的 payload 继续拖库。

## PoC

```text
# 绕过安全狗取库名（报错回显）
ID=1%1eor%1e1%3ddb_name()%1e--
# 错误页：在将 nvarchar 值 '<库名>' 转换成数据类型 int 时失败。

# 同点未拦截的恒真 OR，直接爆数据
ID=1%20or%201=1--
```

说明：`%1e` 为 ASCII 0x1E 记录分隔符的 URL 编码，需保持 URL 编码形态发送，避免被二次编码/解码改变；payload 按目标 WAF 版本实测调整。本会话未复现。

## 变体与关联

- **分隔符变体**：`%09`（Tab）、`%0a`（换行）、`%0b`、`%0c`、`%0d` 等控制字符在多数数据库中也可作空白；WAF 若不归一化即可复用。
- **混合绕过**：控制字符与注释 `/**/`、大小写、`%3d` 编码等组合，可绕过更复杂的规则集。
- **安全狗其它已知绕过**：`~` 按位取反改变「函数=数字」形态（见关联卡）、注释/版本注释解析差异、换行拆关键字等，思路都是利用 WAF 与实际数据库解析器的语义差异。
- 关联：[[web-generic-sqli-mssql-bitnot-negation-type-error-safedog]]、[[web-generic-sqli-safedog-comment-parser-differential-regexp]]、[[web-generic-sqli-waf-newline-keyword-split-hex]]、[[web-generic-sqli-mssql-having-group-by-length-limit-100]]。

## 检测与防御

- **检测**：请求参数原始字节中出现 0x1E/0x0B/0x0C 等异常控制字符；同一参数短时间内出现 `%1e`、`%0a` 与 `or`/`db_name` 等组合；SQL 错误页出现「转换数据类型 int 时失败」；WAF 日志中解码前后不一致的请求。
- **防御**：WAF 侧先做统一解码/字符归一化（剔除或标记控制字符）再做规则匹配；更根本的是应用侧参数化查询消除注入；关闭详细数据库错误；数据库最小权限；对异常控制字符请求直接拒绝并告警。
