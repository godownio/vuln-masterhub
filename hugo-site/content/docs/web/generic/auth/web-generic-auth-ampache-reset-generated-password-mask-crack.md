---
id: web-generic-auth-ampache-reset-generated-password-mask-crack
title: Ampache <=3.9.1 重置密码生成 6 位双字符集随机串且无盐 SHA-256 存库：先重置 admin 密码再经 SQL 注入 dump 哈希，hashcat 掩码秒级还原接管
type: scenario
domain: web
path: web/generic/auth
technique: ampache-reset-generated-password-mask-crack
tags:
- php
- ampache
- password-reset
- weak-random
- unsalted-hash
- hashcat
- mask-attack
- account-takeover
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: Ampache <= 3.9.1
verification:
  verified_by: V1276
  verified_at: '2026-12-14T22:34:58+08:00'
  notes: 已对照原文核对：update_password 无盐 sha256、generate_password 双字符集 aAeEuUyY12345(13)/bBdDgGhHjJmMnNpPqQrRsStTvVwWxXzZ6789(36) 按 time()%2 起交替、lostpassword.php 调用 generate_password(6)、两条 hashcat -m 1400 掩码 ?1?2?1?2?1?2 命令及 X-Forwarded-For 拼接邮件正文问题均与原文一致；Ampache<=3.9.1 原文标题明确；frontmatter 无 sources/source_url；未验证点：未实际 hashcat 复算。
url: /docs/web/generic/auth/web-generic-auth-ampache-reset-generated-password-mask-crack/
draft: false
kb_aliases:
- Ampache 密码重置弱随机
- generate_password 6 位
- 无盐 sha256 密码
- hashcat -m 1400 掩码爆破
- ?1?2?1?2?1?2 mask
- 重置密码后 dump 哈希
---

## 一句话结论

Ampache <= 3.9.1 的密码存储是无盐 SHA-256，而 `lostpassword.php` 重置密码时用 `generate_password(6)` 生成新密码——该函数只在两个小字符集（13 个元音/数字字符、36 个辅音/数字字符）间交替取字符，长度固定 6 位。知道这两个字符集后，重置密码的哈希实际只有约 2×13³×36³ ≈ 2 亿种可能；攻击者先对 admin 触发一次密码重置，再用 SQL 注入 dump 出新的密码哈希，hashcat 掩码模式（`?1?2?1?2?1?2` 及交换两组字符集）可在几秒内还原明文并登录接管。

## 原理

- **无盐 SHA-256**：`update_password()` 直接 `hash('sha256', $new_password)` 后入库，不加盐、不加迭代。相同口令哈希恒定，无法抗离线批量破解，也无法抗彩虹表。
- **重置密码的弱随机生成**：`generate_password($length)` 用两个固定字符串 `aAeEuUyY12345`（13 字符）与 `bBdDgGhHjJmMnNpPqQrRsStTvVwWxXzZ6789`（36 字符），按 `$alt = time() % 2` 决定首位来自哪个集合，之后严格交替。`lostpassword.php` 调用的长度是 6。
- **密钥空间极小**：3 个字符来自 13 字符集、3 个来自 36 字符集，两种奇偶顺序各一遍，总空间约 `2 × 13^3 × 36^3 ≈ 2.05×10^8`；SHA-256 在 GPU 上每秒可算数亿次，掩码爆破在秒级完成。
- **为什么先重置再 dump**：攻击者不知道 admin 原密码，但重置会把 admin 的密码强制改成上述格式的随机串；随即数据库中该账号的哈希就变成"可爆破格式"。SQL 注入（同版本 search.php 未授权注入）负责把新哈希读出来，hashcat 负责还原明文，最后用该密码正常登录后台。
- 与"重置密码邮件发给受害者"无关：整个链条不需要读取邮件，密码格式的确定性让本地爆破等价于拿到明文。

## 触发条件

- 目标为 Ampache <= 3.9.1，`lostpassword.php` 可用，攻击者知道 admin 邮箱/用户名（用户枚举或公开信息）。
- 攻击者能读到数据库中的密码哈希（如 CVE-2019-12385 未授权 SQL 注入、备份/配置泄露）。
- 攻击机有支持掩码攻击的 hashcat（`-m 1400` 对应无盐 SHA-256）与可用 GPU/CPU 算力。

## 利用步骤

1. 对 admin 触发重置：`curl https://target/lostpassword.php --data "email=admin@example.com&action=send"`，admin 的密码被改为 `generate_password(6)` 的随机串。
2. 通过 SQL 注入 dump `user` 表中 admin 的 `password` 字段（无盐 SHA-256 哈希）。
3. 用 hashcat 掩码攻击：先按"元音集首位"跑 `?1?2?1?2?1?2`，再交换两组字符集跑一遍，覆盖 `time()%2` 的两种奇偶。
4. 得到明文后用 `admin` + 明文登录后台，完成接管。

## PoC

```bash
# 1. 触发 admin 密码重置（密码被改成 6 位双字符集随机串）
curl -s "https://TARGET/lostpassword.php" --data "email=admin@example.com&action=send"

# 2. 经 SQL 注入 dump 出 admin 的新密码哈希，保存为 ampache_hash_list.txt

# 3. hashcat 掩码爆破（两种奇偶各跑一次）
hashcat64.exe -m 1400 -w 4 -a 3 ampache_hash_list.txt \
  -1 aAeEuUyY12345 -2 bBdDgGhHjJmMnNpPqQrRsStTvVwWxXzZ6789 \
  '?1?2?1?2?1?2' --outfile=ampache_result.txt -O

hashcat64.exe -m 1400 -w 4 -a 3 ampache_hash_list.txt \
  -2 aAeEuUyY12345 -1 bBdDgGhHjJmMnNpPqQrRsStTvVwWxXzZ6789 \
  '?1?2?1?2?1?2' --outfile=ampache_result.txt -O
```

## 变体与关联

- 掩码的奇偶顺序来自 `$alt = time() % 2`：若已知重置发生的近似时间，可先按对应奇偶只跑一种掩码；两种都跑也能在秒级覆盖。
- 同页还存在次要问题：重置通知邮件正文直接拼接 `X-Forwarded-For`（`A user from <XFF> has requested...`），攻击者可控制邮件中的文本做钓鱼诱导；它不是接管主链的必需环节。
- 与"无盐哈希 + 字典爆破"类卡的区别：本卡的重点是重置流程把密码"强制格式化"为 6 位双字符集随机串，把爆破从字典问题变成确定性的掩码问题。
- 关联同一版本的未授权 SQL 注入（CVE-2019-12385）负责 dump 哈希，构成本卡的取数环节。

## 检测与防御

- 检测：同一 IP 短时间内对多个账号触发 `lostpassword.php` 重置后紧接着出现数据库查询异常/注入特征；密码哈希在重置前后被大量读取。
- 防御：密码存储改用带盐慢哈希（bcrypt/argon2）；重置密码改用 `random_bytes` 等 CSPRNG 并提高长度与字符集；重置通知邮件对 `X-Forwarded-For` 等请求头做转义/丢弃；修复同版本 SQL 注入，切断 dump 链路。
- 边界：只要哈希可读，弱生成密码必被还原；不要把"随机密码"当作抗爆破手段，长度与熵才是关键。
