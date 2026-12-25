---
id: web-generic-sqli-waf-nonascii-emoji-detection-bypass
title: 云 WAF 检测引擎对高字节字符失效：在 %23 与 %0A 之间插入 emoji 或任意 ASCII>127 字符绕过 SQL 注入拦截
type: scenario
domain: web
path: web/generic/sqli
technique: waf-nonascii-emoji-detection-bypass
tags:
- web
- sqli
- waf-bypass
- encoding
- unicode
- emoji
- parser-differential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:40:46+08:00'
  notes: 已对照原文文字核对：在 %23 与 %0A 之间插入 emoji、需叠加 200+ emoji 的一家与单个愤怒脸 emoji（URL 编码 %F0%9F%98%A0，前三字节 %F0%9F%98 亦可）即绕过的另一家、能起作用的为 ASCII>127 字符、MySQL 仍正常执行均与原文一致；原文约 60 处图片为未下载空外链，PoC 为按原文文字复原的结构示意（卡内已注明），未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-waf-nonascii-emoji-detection-bypass/
draft: false
kb_aliases:
- emoji 绕过 WAF
- 非 ASCII 字符绕过 WAF
- '%23 与 %0A 之间插 emoji'
- 高字节字符 WAF 检测失效
- 愤怒脸 emoji 绕过
- URL 编码 %a0 绕过
- emoji 注入绕过 SQL 拦截
---

## 一句话结论

当云 WAF 的 SQL 注入检测引擎处理到 ASCII 值大于 127 的高字节字符（如 emoji 的 URL 编码字节 %F0%9F%98%A0）时会出现检测失效；把 emoji 或任意 >0x7F 字符插进 payload 的 `%23`（`#`）与 `%0A`（换行）之间，MySQL 仍按「注释 + 换行」解析并执行注入，而 WAF 对整段 payload 不再拦截，从而绕过 SQL 注入检测。

## 原理

- **MySQL 侧语义不变**：MySQL 中 `#` 到行尾是行注释，`%0A` 换行结束注释；`union%23<emoji>%0a select` 等价于 `union` 换行 `select`（`#` 注释了 emoji 本身，换行后 SQL 继续），emoji 只是注释内容，不影响注入语句的语法与执行。
- **WAF 侧检测失效**：原文作者在两家云 WAF 上实测，把 emoji 插入 `%23` 与 `%0A` 之间后原本被拦截的注入不再被拦。对多个 emoji 做 URL 编码对比后发现：能起作用的字符都是 ASCII 码超过 127 的字节；常见的愤怒脸 emoji（U+1F620，UTF-8 为 F0 9F 98 A0，URL 编码 `%F0%9F%98%A0`）单独插入即可绕过，其余 emoji 不一定有效。
- **起作用的是高位字节**：作者把愤怒脸 emoji URL 编码的前三字节 `%F0%9F%98` 单独插入 payload 也能绕过，说明不必是完整 emoji，只要夹带 >0x7F 的字节即可；原文据此判断 WAF 的 URL 解码/正则匹配引擎在处理高位字节时出错或截断，导致后续 payload 不再进入检测。
- **两个 WAF 的差异**：其中一家表现为需要叠加 200 个以上 emoji 才能放行（只能多、少一个都不行），作者同时用同长度查询证明 MySQL 仍正常执行、并非单纯「超长查询导致绕过」；另一家与数量无关，换成特定的愤怒脸 emoji 单个即绕过。
- **本质**：WAF 的字符集/编码处理缺陷（非 ASCII 字节使检测引擎失配），属于 WAF 与数据库对同一串字节解析不一致的 parser differential 类绕过。

## 触发条件

- 目标数据库为 MySQL（`#` 行注释 + 换行语义成立），存在可回显或可布尔/时间观察的 SQL 注入点。
- WAF 为在 URL 解码后按字符串/正则做 SQL 关键字检测的云 WAF，且其检测引擎对 >0x7F 字节处理异常（原文两家云 WAF 均受影响，一家需 200+ emoji，另一家单个愤怒脸 emoji 即可）。
- 攻击者可在参数中插入 emoji 或任意 ASCII>127 字符（原始字节或 URL 编码）。
- 响应可区分拦截页与正常回显/执行结果。

## 利用步骤

1. 确认注入点与 WAF 拦截基线：普通 `union select` 等 payload 被 WAF 拦截。
2. 在需要拆分关键字或注释的位置，把 emoji 插进 `%23` 与 `%0A` 之间（先试愤怒脸 emoji，URL 编码 `%F0%9F%98%A0`；或直接插入任意 >0x7F 的字符/字节）。
3. 若单个无效，叠加多个 emoji 再试（原文一家云 WAF 需 200 个以上才放行，且只能多不能少；另一家单个愤怒脸即可）。
4. 放行后按常规 union / 报错 / 盲注步骤取数。

## PoC

```text
# 结构示意（原文截图未随文下载，按原文文字描述复原：emoji 插在 %23 与 %0A 之间）
1' union%23😠%0aselect 1,2,3%23

# URL 编码形态（愤怒脸 emoji = %F0%9F%98%A0；其前三字节 %F0%9F%98 单独插入亦可）
1'%20union%23%F0%9F%98%A0%0Aselect%201,2,3%23
```

## 变体与关联

- 变体：任何 ASCII>127 的字符/字节均可尝试；emoji 可用其 URL 编码的前三字节（如 `%F0%9F%98`）代替完整 emoji；也可叠加大量 emoji（200+）适配对数量敏感的 WAF。
- 关联：[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]（用 `%23%0a` / `%0a` 拆分关键字的同类思路）、[[web-generic-sqli-waf-newline-keyword-split-hex]]（关键字中插 `%0a` 拆正则）。
- 边界：依赖具体 WAF 引擎对高位字节/多字节字符的处理缺陷；对按字节正确解码并按 UTF-8 归一化后再检测的 WAF 失效；原文只给出行为观察，未给出 WAF 内部实现层面的确切原因。

## 检测与防御

- WAF/网关：对 URL 解码后的内容按字节/字符正确归一化，遇到非法或高位字节不应中断检测；对参数中夹带的非 ASCII/emoji 字符与 SQL 关键字混排做告警；对 `%23...%0A` 注释换行拆分结构做语义检测。
- 服务端：参数化查询，避免拼接。
- 检测特征：注入参数中出现 emoji 或 >0x7F 字符并与 SQL 关键字混排、`#` 与换行之间夹带异常字符。
