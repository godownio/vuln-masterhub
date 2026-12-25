---
id: web-generic-graphql-checkpass-encoded-prefix-oracle-bruteforce
title: GraphQL checkPass 把输入逐字符编码后在报错中回显：用密文前缀 oracle 逐位爆破出明文口令
type: scenario
domain: web
path: web/generic/graphql
technique: graphql-checkpass-encoded-prefix-oracle-bruteforce
tags:
- graphql
- oracle
- brute-force
- encoding
- password
- api
- information-disclosure
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1250
  verified_at: '2026-12-14T13:06:48+08:00'
  notes: 已对照原文核对 checkPass 编码回显 oracle 与逐位前缀爆破流程；利用步骤属合理推演，保持 medium 置信度
url: /docs/web/generic/graphql/web-generic-graphql-checkpass-encoded-prefix-oracle-bruteforce/
draft: false
kb_aliases:
- GraphQL 密码校验 oracle
- checkPass 编码回显爆破
- 逐字符编码前缀 oracle
- 密文口令逐位爆破
- GraphQL 密码爆破
---

## 一句话结论

GraphQL 的 `checkPass(memoId, password)` 校验接口在密码错误时把“经过逐字符编码后的用户输入”回显在错误消息里，而库中保存的 password/content 字段是同一编码规则下的密文；由于编码是逐字符确定性映射，攻击者可以把候选明文的编码结果与目标密文做前缀比对，一个字符一个字符地把明文口令和 flag 内容爆破出来。

## 原理

- **逐字符确定性编码**：服务端把每个输入字符按固定表映射成另一个 Unicode 字符（例如 `1` → `为`、`H` → `要`），字符之间一一对应、互不影响，因此编码结果保持前缀关系：明文前缀相同，编码前缀必然相同。
- **错误回显构成 oracle**：`checkPass` 用同一编码函数处理用户提交的 password，再与存储值比较；不相等时把编码后的输入拼进错误消息（如 `"<编码串>" not valid password`）。攻击者提交候选串即可得知其编码结果。
- **前缀比对替代全量爆破**：先通过查询拿到目标密文串（如 memo 的 password 字段），然后提交候选明文前缀；只要回显的编码串与目标密文的对应前缀一致，就说明该前缀正确，继续追加下一字符。逐位进行可把空间从“全串笛卡尔积”降为“长度 × 字符集”。
- **多字符前瞻消歧**：若单个字符映射存在多义，可在候选后多带 1–2 个字符，用连续多位的前缀匹配确认唯一解（文章用 3 位前瞻）。
- **成立边界**：checkPass 可匿名调用；错误消息回显编码后的输入；编码逐字符独立；目标密文可通过同一 GraphQL 接口读取。

## 触发条件

- GraphQL 端点开放且未做请求频率限制；`checkPass`（或类似校验 mutation/query）无需认证即可调用。
- 校验失败响应包含编码后的输入（错误消息、回显字段等）。
- 存储的 password/content 为同规则的逐字符编码密文，且能通过查询接口读取。

## 利用步骤

1. 用 introspection 或字段建议枚举 schema，找到 `checkPass(memoId, password)` 与含 password/content 字段的查询。
2. 查询目标对象，取得 password 与 content 的密文串。
3. 提交 `checkPass(memoId: 1, password:"a")`，从错误消息里提取编码后的回显，建立“明文字符 → 编码字符”的样本。
4. 从空串开始逐位追加候选字符：把 `候选前缀 + 猜测字符` 提交，比较回显编码串与目标密文的对应前缀；命中则固定该字符。
5. 单字符命中不唯一时，用 2–3 位前瞻区分；直到拼出完整明文（文章先爆出 password 明文，再用同样方法爆 content 中的 flag）。

## PoC

```http
POST /graphql HTTP/1.1
Host: target
Content-Type: application/json

{"query":"{\n  checkPass(memoId: 1, password:\"<候选前缀>\")\n}\n"}
```

```text
响应错误消息示例：
{"errors":[{"message":"\"<编码后的候选串>\" not valid password"}]}
```

比对 `<编码后的候选串>` 与目标密文的前缀，逐位推进即可还原明文。

## 变体与关联

- 若错误消息不回显编码结果，可改用布尔差异（true/false）做逐字符判定，但需要能构造前缀比较语义。
- 同样的“编码回显 + 前缀比对”思路可迁移到其他登录/校验接口：只要服务端对输入做确定性变形并回显。
- 与 GraphQL 批量 alias 爆破、速率限制绕过组合可提高效率。

## 检测与防御

- 检测：审计校验接口的错误消息是否回显用户输入；监控同一会话对 checkPass 的高频、递增前缀请求。
- 防御：错误消息只返回统一文案，不回显编码/哈希中间值；对校验接口做速率限制与失败次数锁定；敏感字段（password、content）不应通过 GraphQL 查询直接暴露。
