---
id: web-generic-auth-admin-password-ciphertext-transplant
title: 管理员口令为未知加密串时用普通账号密文移植登录后台：把已知口令的密文写入管理员记录
type: scenario
domain: web
path: web/generic/auth
technique: admin-password-ciphertext-transplant
tags:
- auth
- password
- ciphertext
- hash
- admin-panel
- database
- post-exploitation
- pentest
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:29:12+08:00'
  notes: 已对照原文与全部17张图核对：管理员Pwd为80字节未知加密串且拿不到.cs加密源码、用普通用户密文INSERT进P_Admin(admin)后成功登录后台，与原文图12/13一致；密文移植成立条件（确定性加密、不绑定账号名等外部因子）卡中已写明；dedup top候选（joomla/zblog/fastadmin/已知哈希重置）均为已知算法或格式构造，非同链；原文无组件受影响版本，未设versions；PoC未本机复跑。
url: /docs/web/generic/auth/web-generic-auth-admin-password-ciphertext-transplant/
draft: false
kb_aliases:
- 密文移植
- 密码密文替换管理员
- 加密密码移植登录后台
- password hash transplant
- 未知加密函数登录后台
- 80 字节加密串管理员密码
---

## 一句话结论

已控制数据库但管理员口令字段是未知或不可逆的加密串（如定长 80 字节密文、拿不到加密源码）时，不必破解或伪造：先用自己控制的普通账号把口令改成已知值，让应用自己生成对应密文，再把该密文插入/更新到管理员记录，即可用自己已知的口令以管理员身份登录——只要该加密对同一口令输出稳定且校验时不依赖未一并移植的账号相关因子。

## 原理

- **认证比对的是密文**：登录时应用把提交的口令按自身算法加密，与库中该账号的 Pwd 字段比较；Pwd 字段里存的只是“某个口令的合法加密结果”，本身不绑定“这个口令属于谁”（除非算法把账号名等纳入输入）。
- **未知算法不需要逆向**：管理员密文无法离线构造时，应用的注册/改密流程就是一台“加密 oracle”——把自己的普通账号口令设为已知值，应用会把该口令的密文写进自己的账号行，直接读出即可。
- **移植成立的条件**：加密是确定性的（同口令同密文），且校验输入不包含未随密文一起移植的账号上下文（如 `md5(pw@username)` 中的账号名、存放在其他列的 per-user salt）。满足时，把密文写进管理员行后，用自己已知的口令即可通过校验；bcrypt/argon2 这类带内嵌随机 salt 的哈希也可整体移植（salt 在哈希串内），不能移植的是把账号名等外部因子参与计算的方案。
- **为什么比构造/爆破省事**：无需知道算法、无需逆原密文、无需撞库；一次注册/改密 + 一条 SQL 即可，且原管理员密文可保留用于恢复。
- **管理员记录来源**：可直接 INSERT 一条新管理员行（账号名自定），或 UPDATE 已有管理员行的 Pwd；若登录逻辑还校验 RealName/状态位，一并按表结构补齐。

## 触发条件

- 已控制数据库（sa 直连、webshell 读配置拿凭据、SQL 注入写权限等），可写管理员表。
- 管理员口令字段为未知/不可逆加密，无法按算法构造合法值，且源码不可得或加密函数无法还原。
- 应用存在注册或改密功能，能为自己生成“已知口令”的密文；或已有可用的普通账号。
- 加密对同一口令输出稳定，校验不依赖账号名等未移植的因子（或该因子列也可一并写入）。
- 管理员表可插入新行或被更新，且登录流程不额外要求原密文/二次验证。

## 利用步骤

1. 控制数据库后定位管理员表与普通用户表，观察 Pwd 字段形态（如定长 80 字节加密串），确认原管理员密文并备份。
2. 用自己的普通账号把口令改成已知值（或注册新账号），使应用生成该口令的密文。
3. 查询自己账号行，取出 Pwd 密文。
4. 把密文写入管理员记录：`INSERT INTO 管理员表(AccountName, Pwd, RealName) VALUES('admin', '<自己账号密文>', 'admin')`，或 `UPDATE 管理员表 SET Pwd='<自己账号密文>' WHERE AccountName='admin'`。
5. 用自己已知的口令、以新插入/被覆盖的管理员账号登录后台，验证权限。
6. 操作完成后删除新插入的管理员行或恢复原密文，降低被发现概率。

## PoC

```sql
-- 1) 观察管理员表与自己的账号行（Pwd 为未知算法的加密串）
SELECT AccountName, Pwd FROM P_Admin;
SELECT AccountName, Pwd FROM P_User WHERE AccountName = 'myuser';

-- 2) 把自己账号的密文移植到管理员记录（新建 admin 行）
INSERT INTO P_Admin(AccountName, Pwd, RealName)
VALUES('admin', '<myuser 的 Pwd 密文>', 'admin');

-- 或覆盖已有管理员行
-- UPDATE P_Admin SET Pwd = '<myuser 的 Pwd 密文>' WHERE AccountName = 'admin';

-- 3) 用 myuser 的已知口令以 admin 账号登录后台；完事删除/恢复
-- DELETE FROM P_Admin WHERE AccountName = 'admin';
```

## 变体与关联

- **已知哈希格式**：能还原算法时可直接按格式构造（如 `md5(md5(pw)@user)`），见 [[web-generic-auth-database-admin-password-hash-reset-2fa-disable]]；本卡处理“算法未知/不可逆”的场景。
- **bcrypt/argon2**：无法离线构造，但整串移植仍可行（salt 内嵌在哈希串中）；若 salt 单独存列，需连同 salt 列一起移植。
- **有改密/重置接口**：若接口可指定账号（IDOR）或密文可预测，直接重置管理员口令更省步骤。
- **投递面**：进入数据库的入口可以是 webshell 读配置拿 sa、SQL 注入写权限、备份泄露等；登录后还可配合关闭 2FA 配置。
- **边界**：加密把账号名等外部因子纳入计算且无法移植该因子、登录要求原密文/动态令牌、管理员表变更被审计告警、数据库账号无管理员表写权限时失效。

## 检测与防御

- 检测：管理员表出现新行，或 Pwd 在非管理流程中被更新；同一密文出现在多个账号；注册/改密后紧跟管理员表变更；数据库审计日志中的 INSERT/UPDATE 管理员表操作。
- 防御：口令算法把账号名或独立 salt 纳入计算（`md5(pw@user)`、per-user salt 单独存储），使密文不可跨账号使用；数据库账号最小权限，禁止应用账号写管理员/权限表；管理员表变更审计与告警；后台登录记录来源与操作审计。
