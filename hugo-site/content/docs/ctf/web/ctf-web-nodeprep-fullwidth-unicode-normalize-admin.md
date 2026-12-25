---
id: ctf-web-nodeprep-fullwidth-unicode-normalize-admin
title: Flask 登录用 Twisted nodeprep.prepare 归一化用户名：全角 ＡＤＭＩＮ 经 XMPP stringprep（NFKC+大小写折叠）归成 admin，用全角字符注册即可冒充 admin 身份
type: scenario
domain: ctf
path: ctf/web
technique: nodeprep-fullwidth-unicode-normalize-admin
tags:
- ctf
- web
- flask
- unicode
- normalization
- nodeprep
- nfkc
- username
- admin
- registration
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1401
  verified_at: '2026-12-20T01:19:42+08:00'
  notes: 已对照原文代码片段、截图与说明核对；未复现。
url: /docs/ctf/web/ctf-web-nodeprep-fullwidth-unicode-normalize-admin/
draft: false
kb_aliases:
- nodeprep 全角 用户名 admin
- 全角 ＡＤＭＩＮ 归一化成 admin
- Twisted nodeprep.prepare 注册绕过
- XMPP stringprep 用户名 归一化
- 全角字符 注册 管理员
- flask strlower nodeprep 绕过
---

## 一句话结论

Flask 登录路由把提交的用户名交给 `strlower(...)` 归一化后再查库（`name = strlower(form.username.data); User.query.filter_by(username=name).first()`）；该归一化用的是 Twisted 的 `nodeprep.prepare`（XMPP stringprep：NFKC 兼容分解 + 大小写折叠），全角「ＡＤＭＩＮ」会被归一化成 `admin`（截图实测 `nodeprep.prepare("ＡＤＭＩＮ") == 'admin'`）。于是用全角（兼容）字符去注册，就能得到“字面不同、逻辑上等于 admin”的用户名——注册侧若按原始输入判重/入库，唯一性检查与登录归一化不一致，便可注册出/冒充 admin。

## 原理

- **nodeprep 是什么**：Twisted 的 `twisted.words.protocols.jabber.xmpp_stringprep.nodeprep` 是 XMPP 的 node 字符串预处理（stringprep）：先做 Unicode 映射与 NFKC 归一化，再做大小写折叠（casefold），得到小写规范形式。原文截图：`nodeprep.prepare("ＡＤＭＩＮ")` → `'admin'`，`nodeprep.prepare("ADMIN")` → `'admin'`。
- **全角兼容字符**：全角大写字母 U+FF21–U+FF3A（Ａ…Ｚ）在 NFKC 下兼容分解为 ASCII `A`–`Z`，再经大小写折叠成小写 → 字面与 `admin` 完全不同、归一化后相等。连字、上标数字等兼容字符同理。
- **归一化不一致就是绕过点**：登录侧 `name = strlower(form.username.data)` 归一化后 `filter_by(username=name)` 再校验口令并 `login_user`；若注册侧查重/入库没有用同一个归一化（按原始字节判重或原样入库），全角变体就不会被判成重名，而登录时又被折叠成 `admin`——从而让身份变成管理员（或以管理员账号登录）。
- **为什么成立**：身份标识在“比较前被规范化”而“存储/判重时未同步规范化”时，规范化等价类里的不同表示会绕过唯一性约束（与「admin+尾随空格」「大小写不敏感」同类，只是这里由 stringprep/NFKC 触发）。
- **原文信息边界**：文章只给了 login 视图里 `strlower` 的片段、一句“u型编码注册就行了”和上述 nodeprep 截图；注册路由的具体判重/入库写法未贴出（源码外链在原文）。机制以截图与片段为准。

## 触发条件

- 应用对用户名做 Unicode 归一化（Twisted nodeprep、NFKC、casefold/lower 等）后再用于查询或权限判断；
- 注册与登录对用户名的归一化处理不一致（至少一侧没做），或注册判重只比较原始输入；
- 用户名允许 Unicode 输入（未限制为 ASCII）；
- 管理员身份由用户名（如 `admin`）判定，或存在用户名可被归一化撞上的内置账号。

## 利用步骤

1. 本地验证归一化：`nodeprep.prepare("ＡＤＭＩＮ") == 'admin'`、`nodeprep.prepare("ADMIN") == 'admin'`（原文截图）。
2. 用全角字符形式的用户名（把 `admin` 每个字母换成全角 `ａｄｍｉｎ`/`ＡＤＭＩＮ` 等兼容写法）加自己的密码去注册。
3. 用同一用户名（或归一化后等于 `admin` 的写法）登录：登录侧 `strlower` 归一化成 `admin`，命中管理员账号/管理员身份。
4. 访问需要管理员身份的页面取 flag。

## PoC

```python
from twisted.words.protocols.jabber.xmpp_stringprep import nodeprep
nodeprep.prepare("ＡＤＭＩＮ")  # 'ＡＤＭＩＮ' -> 'admin'
nodeprep.prepare("ADMIN")                         # -> 'admin'

# 注册表单提交全角用户名，密码自定
username = "ａｄｍｉｎ"       # 'ａｄｍｉｎ'
# register: username=<上述全角串>, password=<your password>
# login  : username=<同一串（或任意归一化后为 admin 的写法）>
```

（原文没有贴出 HTTP 路径与注册路由源码，这里只保留可确认的归一化事实与表单字段语义。）

## 变体与关联

- **同族 Unicode 归一化/大小写折叠不一致**：[[web-generic-auth-unicode-casefold-login-upper-lower-conflict]]、[[web-generic-auth-uppercase-after-filter-dotless-i-admin-bypass]]、[[web-generic-sqli-mysql-trailing-space-pad-constraint-admin-login]]（MySQL 尾空格等价）、[[ctf-web-unicode-ligature-uppercase-collision]]、[[web-python-unicode-normalization-identifier-collision-length]]、[[web-generic-auth-json-invalid-unicode-surrogate-role-truncation]]。
- **变体**：任何对用户名/邮箱 localpart/域名做 stringprep、IDNA、NFKC 规范化的系统都可能出现“归一化同形”绕过（全角、连字、上标数字、兼容字符）；反过来，若唯一约束建在归一化后的列上，则试同形但不折叠的字符（土耳其无点 ı、长 s ſ 等，视所用折叠版本）看是否有漏网。
- **边界**：若注册与登录都调用同一归一化且唯一约束在归一化值上，就无法重复注册；此时要看是否能用其他表示（不同 Unicode 兼容字符是否被同一 profile 折叠）。

## 检测与防御

- 注册与登录使用同一个归一化函数，并把唯一约束建在归一化后的值上；归一化后拒绝保留名（admin 等）。
- 用户名限定 ASCII 白名单，或归一化后要求与原串逐字节相等（不同表示直接 400）。
- 检测：日志里出现非 ASCII/全角用户名字符、同一归一化键对应多条账号记录，应告警并排查。
