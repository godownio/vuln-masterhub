---
title: 哈希
weight: 1
---

# 哈希

## 这层是什么

长度扩展、碰撞、彩虹表与 HMAC 误用。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [BCrypt 72 字节截断认证绕过（CVE-2025-22228）：Spring Security 未校验密码长度，前 72 字节相同的任意长密码都能通过 matches](crypto-hash-bcrypt-72-byte-truncation-auth-bypass/) | verified | high | 2026-12-10 |
| [MD5 chosen-prefix 碰撞（hashclash）：给两段不同内容的前缀各造一个同 MD5 的文件，绕过『内容不同、MD5 相同』校验](crypto-hash-md5-chosen-prefix-collision-hashclash-two-files/) | verified | high | 2026-12-18 |
| [MD5 identical-prefix 碰撞对：两个不同字符串哈希相同，绕过 md5($a) === md5($b) 强比较](crypto-hash-md5-identical-prefix-collision-pair-strict-compare/) | verified | high | 2026-11-07 |
| [MD5 三碰撞构造：identical-prefix 二碰撞嵌套两次 + 三层嵌套协议](crypto-hash-md5-three-way-collision-nested-fastcoll/) | verified | high | 2026-11-06 |
| [MD5 二进制摘要用 strcmp 比较：空字节截断只需碰撞 3 字节前缀](crypto-hash-md5-digest-strcmp-nullbyte-truncation/) | verified | high | 2026-11-05 |
| [MD5 长度扩展打 md5($secret . username . password) 登录校验：用 sample-hash=md5($secret.'admin'.'admin') 与 secret 长 15 字节生成 glue，令 username=admin、password=admin+padding+后缀伪造 getmein cookie](crypto-hash-md5-length-extension-username-password-concat-cookie-forge/) | verified | high | 2026-12-22 |
| [MD5 长度扩展攻击：已知 key 长度与 md5(secret||password)，伪造 admin 密码哈希接管账户](crypto-hash-md5-length-extension-password-forge-admin/) | verified | high | 2026-11-06 |
| [md5(secret+param+action) 签名 oracle 的 MD5 长度扩展：/geneSign 只签 action=scan，hashpump 追加 read 让 action 同时含 scan 与 read](crypto-hash-md5-length-extension-action-signature-oracle/) | verified | high | 2026-12-15 |
| [password_hash 当会话签名：BCrypt 72 字节截断使 JSON 尾部未被认证，篡改 theme 为 phar:// 包含上传 phar 触发 RCE](crypto-hash-bcrypt-72-signature-truncation-phar-include/) | verified | high | 2026-12-14 |
| [SHA256 长度扩展：secret 前缀 MAC 追加字段并伪造摘要](crypto-hash-sha256-length-extension-append-field/) | verified | high | 2026-11-06 |
| [无分隔符 hex 拼接哈希碰撞：s2h=join(hex(ord(c))[2:]) 时 admi\x06\x0e 与 admin 同哈希（变长编码非单射）](crypto-hash-hex-concat-no-separator-nibble-collision/) | verified | high | 2026-12-19 |
| [无分隔符哈希拼接的字段边界滑动：md5(secret+param+action) 用 /geneSign?param=flag.txtread 出签，等价于 param=flag.txt 且 action=readscan 的合法签名](crypto-hash-md5-concat-ambiguity-signature-reuse/) | verified | high | 2026-12-15 |
| [自写 MD5 参考实现用于逆向比对：448 位填充、512 分组小端解包、常量表与已知向量校验，判定魔改点](crypto-hash-md5-reference-implementation-diff-magic-variant/) | verified | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
