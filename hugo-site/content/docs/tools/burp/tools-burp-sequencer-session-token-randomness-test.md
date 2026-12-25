---
id: tools-burp-sequencer-session-token-randomness-test
title: Burp Sequencer 会话令牌随机性测试：清除 Cookie 重新认证取 Set-Cookie 响应送入 Sequencer，约 10000 次采样判断 token 可预测性
type: scenario
domain: tools
path: tools/burp
technique: burp-sequencer-session-token-randomness-test
tags:
- burp
- burp-pro
- session
- token
- randomness
- entropy
- cookie
- pentest
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:17:09+08:00'
  notes: 已对照原文 0x03-7/7.1 节核对：清除所有 Cookies→重新认证→把带 Set-Cookie 头的返回包发给 Burp Sequencer→约 10000 次请求判断随机性/可预测性→不足则考虑 Session 劫持；并检查 Set-Cookie 的 Secure/HttpOnly（0x03-7 节），均与卡片一致；保留判定：虽为 Burp GUI 流程，但包含可迁移会话管理测试方法（清 Cookie 取全新签发 token、取样量经验值、Secure/HttpOnly 检查），且与既有 tools/burp 会话类卡（macro-session-rule 0.8555、token-extractor 0.8544、csrf-token-tracker 0.8545）同族有先例，保留；dedup 除自身外 top 候选全为 new 且均为 token 自动刷新/提取或弱 token 利用链，机制不同，dedup_review 成立；原文为方法论无版本区间，未设 affected_versions；无 PoC 已在卡中注明；未本地复现。
url: /docs/tools/burp/tools-burp-sequencer-session-token-randomness-test/
draft: false
kb_aliases:
- Burp Sequencer
- 会话令牌随机性测试
- session token 可预测性
- token 熵分析
- 会话劫持前置检测
---

## 一句话结论

评估会话 token 是否可预测时，用 Burp Sequencer 对服务端签发的 token 做统计随机性分析：先清除所有 Cookie 重新认证（保证 token 是全新签发的），把带 Set-Cookie 头的返回包发给 Sequencer，让它对同一签发点反复采样并分析，通常约 10000 次请求就能判断 token 的随机性与可预测性；随机性不足就考虑会话劫持，同时检查 Set-Cookie 是否带 Secure 与 HttpOnly 标识。

## 原理

- **会话安全依赖 token 不可预测**：token 应有足够熵并来自密码学安全随机源；若由时间戳、自增计数、弱 PRNG 等可预测材料派生，攻击者就能预测或枚举他人会话，实施会话劫持。
- **Sequencer 的工作方式**：从指定的响应位置（Set-Cookie 头、响应体或自定义起止/正则）提取 token，按配置反复重放同一请求收集大量样本（live capture），再对样本做字符分布、位级、熵与相关性等统计检验，给出随机性结论。
- **样本量**：样本越多结论越可靠；原文的经验是 10000 次请求左右就差不多可以判断随机性和可预测性。
- **结论的用法**：若 token 随机性不达标（可预测/有序），就可以推导会话劫持利用思路；所以这一步是决定是否投入会话预测的前置测试。
- **Cookie 属性同属会话管理检查**：Response 的 Set-Cookie 若缺 Secure 或 HttpOnly，属于明显缺陷（Secure 防止 token 走明文信道泄露，HttpOnly 防止 XSS 读取），应记录。
- **传统应用还会把 session 内容存在客户端**：其中可能含加密/序列化的敏感数据，值得一并检查。

## 触发条件

- 有授权测试；使用 Burp Suite Professional（Sequencer 属 Pro 功能）。
- 能观察到一个每次请求都会签发/刷新 token 的响应（Set-Cookie 或 body 中的 session token，如登录接口）。
- 知道 token 在响应中的位置与长度，便于配置提取规则。

## 利用步骤

1. 清除浏览器与 Burp 中该站点的所有 Cookie，重新认证一次，拿到全新签发的 session token。
2. 在 Burp 的 Proxy 历史中找到带 Set-Cookie（或 token）的响应，右键发送到 Sequencer。
3. 在 Sequencer 中确认 token 提取位置（Cookie / 响应头 / 响应体，自定义起止符或正则）与 token 长度。
4. 配置采样请求（Cookie 是否固定、请求方式等）后开启 live capture，持续采样；按原文经验约 10000 次请求即可得到较可靠判断。
5. 查看分析结果：样本数量、字符/位级统计与总体随机性评估；若判定可预测/随机性不足，记录并尝试按预测算法推算 token 做会话劫持。
6. 同时检查 Set-Cookie 是否设置 Secure、HttpOnly（缺失则记录缺陷）。

## PoC

无 PoC（Burp GUI 流程）；原文未给出具体目标与命中结果。

## 变体与关联

- 相关弱点：token 由时间戳/弱随机派生导致可碰撞、可预测（如 [[web-generic-race-condition-time-based-reset-token-collision]] 时间派生重置 token 并发碰撞）；会话 ID 可读/可枚举导致的会话劫持（如 [[web-generic-auth-php-session-file-read-hijack-admin]]）。
- 关联：[[tools-burp-compare-site-maps-two-account-authz-diff]] 同属 Burp Pro 内置功能的会话/权限测试流程。
- 边界：Sequencer 只做统计评估，能否真正利用还取决于是否能预测下一个有效 token；若服务端不随请求刷新 token，采样会重复同一值，需换签发点。

## 检测与防御

- 服务端用密码学安全随机数（至少 128 位熵）生成会话标识，登录/权限提升后重新签发。
- Set-Cookie 加 Secure、HttpOnly（必要时 SameSite）；token 不放在 URL 中。
- 对同一账号的异常并发、可预测性 Cookie 加监控并在风险时强制失效。
