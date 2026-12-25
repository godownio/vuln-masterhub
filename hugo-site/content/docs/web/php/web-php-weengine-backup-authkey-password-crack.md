---
id: web-php-weengine-backup-authkey-password-crack
title: 微擎源码与数据库备份泄露：利用 md5(口令+salt+authkey) 离线还原后台管理员口令
type: scenario
domain: web
path: web/php
technique: weengine-backup-authkey-salt-md5-admin-credential
tags:
- php
- weengine
- cms
- backup
- credential
- md5
- authkey
- hash-cracking
- admin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1198
  verified_at: '2026-12-14T00:00:49+08:00'
  notes: 已对照原文全文与全部图片核对：forget.ctrl.php 中 md5(password.salt.authkey) 算法、config.php authkey、ims_users 备份数据与 md5 查询解密登录均与卡一致；未验证点：hashcat 模式10用法为等价换算，原文未演示
url: /docs/web/php/web-php-weengine-backup-authkey-password-crack/
draft: false
kb_aliases:
- 微擎备份破解管理员密码
- WeEngine ims_users 口令还原
- md5(password+salt+authkey)
- data/config.php authkey 利用
- 数据库备份登录后台
- 源码备份 管理员 口令
---

## 一句话结论

网站备份泄漏（含源码 `data/config.php` 与 `data/backup` 下的数据库导出）后，可从 `ims_users` 表取出管理员用户名、口令哈希与每用户 `salt`，再从 `data/config.php` 取出全局 `authkey`；微擎的口令算法是 `md5(password . salt . authkey)`，把 `salt+authkey` 当作整体盐即可用现成 md5 查询/爆破工具还原明文口令，直接登录后台。

## 原理

- 微擎（WeEngine）用户口令不存储明文，也不使用 PHP 自带 `password_hash`，而是自定义拼接：`$password = md5($password . $member_info['salt'] . $_W['config']['setting']['authkey']);`（找回密码 `forget.ctrl.php` 与登录校验同一算法）。每个用户有独立 `salt`，`authkey` 是站点级全局密钥，位于 `data/config.php` 的 `$config['setting']['authkey']`。
- 因为 `salt` 与 `authkey` 都是固定值，算法退化为"固定盐的 md5"，等价于 `md5($pass.$salt')`，其中 `salt' = salt . authkey`。这类格式是公开 md5 查询库（如 cmd5 的 `md5($pass.$salt)` 类型）与 hashcat 模式 10 的标准输入，弱口令可秒破。
- 备份文件通常是整站压缩包：`data/backup/` 下有 `volume-*.sql` 分卷（`INSERT INTO ims_users` 含 `username/password/salt`），`data/config.php` 同时给出数据库凭据与 `authkey`。二者同源泄露，等于把"哈希 + 盐 + 站点密钥"整套交给攻击者。
- 危害：还原出的口令往往就是管理员后台口令（也可能复用到其他系统），攻击者由此取得后台权限，进入后续任意文件写入等利用链。

## 触发条件

- 目标站点存在可下载的整站源码/备份（常见 `backup.zip`、`www.tar.gz`、`data/backup/*.sql`、`.git` 泄漏等），或已能读取 `data/config.php` 与数据库备份。
- 备份中的 `ims_users` 口令哈希对应弱口令，或可在 md5 查询库/字典中命中。
- 后台登录入口可达且未做额外二次认证/来源限制。

## 利用步骤

1. 解压泄漏的备份包，在 `data/backup/` 找到数据库导出分卷，检索 `ims_users` 表的 `INSERT` 语句，记录管理员的 `username`、`password`（32 位 md5）、`salt`。
2. 读取 `data/config.php`，取 `$config['setting']['authkey']`（以及数据库连接信息）。
3. 将 `salt` 与 `authkey` 拼接为组合盐 `salt' = salt . authkey`，把哈希按 `md5($pass.$salt)` 类型提交到 md5 查询库，或本地字典/规则爆破。
4. 命中后得到明文口令，用 `username` + 明文登录 `web/index.php` 后台。
5. 登录后先更新缓存，再进入后续利用（如云服务 token 写入、数据库备份、文件写入拿 shell）。

## PoC

```python
import hashlib

def weengine_hash(pw: str, salt: str, authkey: str) -> str:
    return hashlib.md5((pw + salt + authkey).encode()).hexdigest()

target  = '<ims_users.password 的 32 位 md5>'
salt    = '<ims_users.salt>'
authkey = '<data/config.php 的 setting.authkey>'

with open('rockyou.txt', encoding='utf-8', errors='ignore') as f:
    for line in f:
        pw = line.rstrip('\n')
        if weengine_hash(pw, salt, authkey) == target:
            print('cracked:', pw)
            break
```

等价的 hashcat 用法（组合盐 = salt+authkey，模式 10 = `md5($pass.$salt)`）：

```bash
hashcat -m 10 -a 0 '<password_hash>:<salt><authkey>' rockyou.txt
```

说明：算法取自程序源码，PoC 为按该算法的本地复算示例，未在真实目标执行；仅限授权测试。

## 变体与关联

- 变体：`salt` 为空的历史数据退化为 `md5(password . authkey)`；多用户表（如 `ims_users` 与模块自有用户表）可能共用或另设算法，需分别核对源码。
- 变体：无整站备份但能读 `data/config.php` 与数据库时，同样可导出 `ims_users` 后离线破解。
- 关联：本链后续见同文的微擎后台 `cloud dock download` 签名伪造任意文件写入卡（用后台权限 + `authkey` 写 webshell）；通用模式见 WordPress 备份 SQL 中 phpass 哈希破解卡（备份中的历史口令哈希）。
- 边界：口令为强随机值且查询库/字典不命中时破解失败；`authkey` 或备份缺失时算法盐不完整；后台有 IP 白名单/双因素时即使拿到口令也未必能登录。

## 检测与防御

- 检测：站点根目录出现可下载的 `backup.zip`/`*.sql`/`*.tar.gz`；`data/backup/` 可被外部访问；后台登录日志出现"正确口令但陌生 IP/非常用时段"的登录。
- 防御：备份文件移出 Web 根目录并加密，禁止 `data/backup`、`.git`、`*.sql` 外部访问；`data/config.php` 权限最小化并定期轮换 `authkey`；后台口令使用强随机值，禁止与其它系统复用；后台增加 IP 限制与二次认证。
