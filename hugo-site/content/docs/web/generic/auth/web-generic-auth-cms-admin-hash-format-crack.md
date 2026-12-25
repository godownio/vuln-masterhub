---
id: web-generic-auth-cms-admin-hash-format-crack
title: 常见 CMS 管理员口令哈希格式与破解：DedeCMS 20 位截断 MD5、PHPCMS v9 md5(md5($pass).$salt)、Discuz password:salt 带盐还原
type: scenario
domain: web
path: web/generic/auth
technique: cms-admin-password-hash-format-crack
tags:
- cms
- password
- hash
- md5
- salt
- cracking
- dedecms
- phpcms
- discuz
- credential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1501
  verified_at: '2026-12-22T03:03:43+08:00'
  notes: 已对照原文 1.3.1 第7点核对：DedeCMS 20 位口令去前 3 位与最后 1 位后 MD5 解密、PHPCMS v9 的 md5(md5(pass).salt)、Discuz ucenter_members(7.x+)/cdb_members(6.x) 与 password:salt 示例一致；开源 CMS 名称按规则保留；原文无受影响版本区间未设 affected_versions；无同链卡。
url: /docs/web/generic/auth/web-generic-auth-cms-admin-hash-format-crack/
draft: false
kb_aliases:
- DedeCMS 20 位密码
- dede_admin 密码 MD5
- PHPCMS v9 密码 salt
- Discuz ucenter_members 密码
- ucenter_members 哈希破解
- CMS 管理员口令哈希
- password:salt 破解
---

## 一句话结论

拿到 CMS 数据库里的管理员口令哈希后，先按具体 CMS 的存储格式处理再破解：DedeCMS 既有直接 MD5、也有 20 位形式（原文：去掉前 3 位和最后 1 位后对剩余值做 MD5 解密）；PHPCMS v9 的密码带 `salt`，需按 `md5(md5($pass).$salt)` 算法破解；Discuz 7.x+ 账号在 `ucenter_members`（6.x 为 `cdb_members`）表，需把 `password` 与 `salt` 拼成 `password:salt`（如 `a0513df9929afc972f024fa4e586e829:399793`）走带盐 MD5 破解。命中管理员口令后登录后台，再从后台功能上传/改写 WebShell。

## 原理

- **DedeCMS**：旧版管理员口令字段存在两种形态——直接 32 位 MD5，或 20 位字串；原文给出 20 位时的处理是“去掉密码中的前 3 位和最后 1 位，然后对剩余的值进行 md5 解密”。（原文如此；实操前建议对照目标版本源码中的口令生成函数确认截取规则。）
- **PHPCMS v9**：口令哈希使用每账号的 `salt`，算法为 `md5(md5($pass).$salt)`——先对口令取一次 MD5 十六进制，拼上 salt 后再取一次 MD5。破解脚本/工具必须按该算法并把对应 salt 代入候选计算，按普通无盐 MD5 查不到。
- **Discuz**：用户表为 `ucenter_members`（Discuz 7.X 及以上）或 `cdb_members`（Discuz 6.x），口令由 `password` 与 `salt` 两列组成；原文给出的待破解形态是 `password:salt`，例如 `a0513df9929afc972f024fa4e586e829:399793`（口令哈希在前、salt 在后）。
- **为什么**：不同 CMS 的哈希算法/加盐与截断规则不同。先识别 CMS 与字段、选对算法（无盐 MD5、double MD5+salt、带 salt 的 `hash:salt` 串），hashcat/John/在线站点或自写脚本才能正确还原明文；这类哈希是 MD5 系、速度快且账号常为弱口令，字典/爆破命中率高。

## 触发条件

- 已获得 CMS 数据库/备份/SQL 导出中管理员表或会员表的口令哈希及 salt（如 DedeCMS 的 `dede_admin`、PHPCMS v9 管理员表、Discuz 的 `ucenter_members`/`cdb_members`）。
- 能通过库内容或源码确定 CMS 类型、口令字段与加盐方式。
- 管理员口令为字典可命中或有足够算力爆破，或在线站点能反查到。
- 授权测试环境。

## 利用步骤

1. 通过 SQL 注入拖库、备份下载、任意文件读取、源码泄露或数据库弱口令，拿到 CMS 管理员表数据。
2. 识别 CMS 与字段：
   - DedeCMS：看 `dede_admin`/`dede_member` 的 `pwd`，为 32 位或 20 位；20 位按原文规则去前 3 位和最后 1 位后 MD5 解密。
   - PHPCMS v9：按 `md5(md5($pass).$salt)` 算法并带对应 salt 破解。
   - Discuz：查 `ucenter_members`（7.X+）或 `cdb_members`（6.x），把 `password:salt` 拼接（例 `a0513df9929afc972f024fa4e586e829:399793`）。
3. 把处理好的 hash（及 salt）交 hashcat/John/在线站点/自写脚本爆破，得到明文口令。
4. 以管理员登录后台，通过模板编辑/上传/文件管理等功能写 webshell 或重置其它口令。

## PoC

```text
# DedeCMS：32 位 MD5 直接查；20 位串按原文去掉前 3 位与最后 1 位后做 MD5 解密
<pwd32>
<20char-pwd>

# PHPCMS v9：口令哈希算法（salt 取目标账号的 salt 列）
md5(md5($pass).$salt)

# Discuz：password:salt 形式交给带盐 MD5 破解
a0513df9929afc972f024fa4e586e829:399793
```

```python
import hashlib
# PHPCMS v9: md5(md5(pass).salt)
def phpcms_v9(passwd: str, salt: str) -> str:
    return hashlib.md5((hashlib.md5(passwd.encode()).hexdigest() + salt).encode()).hexdigest()
```

## 变体与关联

- 关联 [[pentest-initial-access-source-leak-credential-mining-dedecms-admin]]：DedeCMS 源码泄露 + 管理员无盐 MD5 弱口令登录后台。
- 关联 [[web-generic-auth-php-crypt-salt-00-des-hash-crack]]、[[web-generic-auth-ampache-reset-generated-password-mask-crack]]：其它 PHP 应用口令哈希格式与破解。
- 关联 [[pentest-lateral-movement-ruoyi-salted-md5-hashcat-cracking]]、[[pentest-lateral-movement-jspxcms-sha1-salt-dictionary-hash-collision]]：带盐哈希离线碰撞。
- 变体：Discuz 还有 `UC_KEY` 直接 getshell 等链；管理员口令破解后可登录后台用模板/上传拿 shell。

## 检测与防御

- 检测：后台大量失败登录、同一来源尝试多账号；数据库导出/备份泄露；弱口令。
- 防御：CMS 管理员使用强口令；及时升级/打补丁；数据库备份与源码不放 Web 可访问目录；限制管理员入口来源 IP；口令存储升级为 bcrypt/argon2 等强加盐算法。
