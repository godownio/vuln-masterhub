---
id: web-generic-race-condition-login-key-cache-session-xor-known-plaintext-key-recovery
title: 两步登录第一步按用户名把加密 key 缓存进当前 sid：与写操作并发抢用目标用户 key 异或加密可控明文，密文与已知明文异或直接解出目标用户 note
type: scenario
domain: web
path: web/generic/race-condition
technique: two-step-login-cached-key-race-xor-known-plaintext
tags:
- web
- race-condition
- login
- session
- flask
- xor
- known-plaintext
- key-recovery
- cache
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1423
  verified_at: '2026-12-20T13:00:06+08:00'
  notes: 已对照原文全文与图01/02核对：webapp.py 中 /login/user 在密码校验前 backend.cache_save(sid, get_key_for_user(username))、K_LOGGED_IN=False、/note/add 用 cache_load(sid) 的 key 做 xor_1337_encrypt 并 hex 存库，均与原文源码一致；图01 为 note 2270 的十六进制密文（即原文脚本里的 a，2ED0F9CD... 开头，抢用 admin key 加密，页面显示的创建者是非预期登录到的另一账号），图02 为 a^97^c 逐字节解密的输出；已修正卡内 PoC 注释中 a/c 与「admin note(id=1) / 抢用 admin key 的 note」的错配（原文 a=note 2270 密文、c=admin note 密文；异或对称故结果不变），利用步骤改用 own_ct 记法，并同步 staging。未验证点：未复跑竞态；原文称图01 登录到了非预期账号但密文由 admin key 加密，卡内照录未深究；c 为 id=1 密文系由原文「解密id为1的note」推得。dedup 候选均为 Flask/竞态旁的 related/new（two-step-login-session-user-uid-swap 已核对为身份改绑另一链），非同链。
url: /docs/web/generic/race-condition/web-generic-race-condition-login-key-cache-session-xor-known-plaintext-key-recovery/
draft: false
kb_aliases:
- 登录缓存 key 竞态
- cache_save sid key
- 两步登录 key 混淆
- 异或已知明文还原 key
- 抢用 admin key 加密 note
- Flask 登录第一步缓存用户 key
---

## 一句话结论

Flask 笔记应用把登录拆成两步：第一步 `POST /login/user` 在**校验密码之前**就按提交的用户名 `backend.cache_save(sid=flask.session.sid, value=backend.get_key_for_user(username))`，把该用户的加密 key 存进当前 session 的 sid；攻击者已登录状态下并发循环 `POST /note/add`（明文全 `a`）与 `POST /login/user login=admin`，部分 note 就会用 admin 的 key 做 XOR 加密；`admin_note_ct ⊕ own_note_ct ⊕ 'a'` 消去 key 直接得到 admin 那条 note 的明文。

## 原理

- **应用数据模型**：每个用户一个 key；`/note/add`（`@loginzone` 要求已登录）里 `key = backend.cache_load(flask.session.sid)`，`text = backend.xor_1337_encrypt(data=text, key=key)` 后 `hex_encode` 存库；查看 note 时用当前用户 key 异或解密。被 admin 写的 note（id=1）就是目标。
- **两步登录缺陷**：第一步 `/login/user`：
  ```python
  username = get_required_params("POST", ['login'])['login']
  backend.cache_save(sid=flask.session.sid, value=backend.get_key_for_user(username))
  ...
  flask.session[K_LOGGED_IN] = False
  flask.session[K_AUTH_USER] = username
  return do_302("/login/auth")
  ```
  key 缓存发生在密码校验之前，且 cache 的键只是 `flask.session.sid`——攻击者可以把自己的已登录 session 的 cache 值改成任意用户的 key。响应随后把 `K_LOGGED_IN` 置 False，但这个赋值只影响之后的请求。
- **竞态窗口**：`/note/add` 的 `@loginzone` 校验（已登录）与之后 `cache_load(sid)` 取 key 不是原子的。攻击者并发发两类请求：已在 handler 内的 `/note/add` 通过了登录校验、还没来得及 `cache_load`，此时 `/login/user login=admin` 把 admin 的 key 写入同一 sid 的 cache → 这一条 note 就用 admin 的 key 做了 XOR。
- **已知明文消 key**：XOR 下 `own_ct = 'a'⊕K_admin`、`admin_ct = M⊕K_admin`，两式异或：`own_ct ⊕ admin_ct ⊕ 'a' = M`（也可以先 `K_admin = own_ct ⊕ 'a'` 还原 key 再解任意密文）。文章脚本正是逐字节 `int(a[i:i+2],16) ^ 97 ^ int(c[i:i+2],16)`。
- 为什么能认出哪条被 admin key 加密：新增 notes 里用自己 key 解不开的那条（图里 note 2270 的密文）。

## 触发条件

- 两步登录：第一步只凭用户名就在服务端把该用户的加密 key 缓存到当前 session/sid（先于密码校验）。
- 已登录后的写操作从该 cache 取 key 加密攻击者可控明文。
- 同 session 可并发请求、缓存无锁/无归属校验（或服务端存在可并发的处理窗口）。
- 攻击者拥有自己的可登录账号。

## 利用步骤

1. 正常登录自己的账号（session 为已登录状态）。
2. 用 Burp Intruder/多线程在同一 session 下循环 `POST /note/add`，`text` 填尽可能长的 `aaaa...`。
3. 同时（同一 session cookie）反复 `POST /login/user`，`login=admin`（不带密码）。
4. 查看自己新增的 notes，找到用自己 key 解不开的密文 `own_ct`（它由 admin 的 key 加密）。
5. 逐字节计算 `admin_plain[i] = admin_note_ct[i] ^ 0x61 ^ own_ct[i]`（`0x61='a'`），或先 `K_admin[i] = own_ct[i] ^ 0x61` 得 key 再解。

## PoC

```text
# 1) 已登录自己的账号后（同一 session）并发：
POST /note/add
text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...(尽量长)

POST /login/user
login=admin
# -> 302 /login/auth；admin 的 key 被 cache_save 进本 sid

# 2) 原文脚本里 a = 抢用 admin key 加密出的 note（图01 note 2270）密文、c = admin note(id=1) 密文，逐字节消 key：
```

```python
a = '2ED0F9CDF3D3B08F...'   # 抢用 admin key 加密的 note 密文（hex，图01 note 2270）
b = 'aaaa...'               # 自己提交的明文
c = '07D8B68CDB92A687...'   # admin note(id=1) 密文（hex）
ans = ''
for i in range(0, 200, 2):
    x = int(a[i:i+2], 16) ^ 97 ^ int(c[i:i+2], 16)   # 97 = ord('a')
    ans += chr(x)
    print(ans)              # 逐字节吐出 admin note 明文
```

## 变体与关联

- 关联：[[web-generic-race-condition-two-step-login-session-user-uid-swap]]（同型"两步登录第一步只凭用户名改写当前 session 状态 + 并发已鉴权请求"的竞态，但那条改的是 session.user_uid 身份、打的是授权；本卡改的是缓存的加密 key、打的是 XOR 密文的机密性/已知明文还原）。
- 变体：cache 值不一定是 key，也可能是 token/权限位；已知明文不一定是 `a`，任何可控长明文都行；复位后 K_LOGGED_IN=False 只影响后续请求，可用多线程抢先进入 handler。
- 边界：若 `/login/user` 在缓存前校验密码、或写操作与登录校验在同一锁内、或 cache 按 (sid, username) 分开，则窗口不存在。

## 检测与防御

- 防御：密码校验通过前不写任何与该用户相关的状态（key/token）到 session/缓存；第二步登录只从 session 里第一步暂存的 username 取 key，且以“已验证”标记为条件；cache 写入带锁并与登录态一致；XOR 这类无认证加密应换带认证的加密（或至少不要用可控明文可消的异或）。
- 检测：对同一 session/sid 出现高频 `/login/user`（不同 username）与 `/note/add` 交错；同一 sid 的 cache key 频繁变化；登录第一步后未走 `/login/auth` 即继续写操作。
- 响应：固定/轮换用户 key 并重加密存量 note；审查 session 缓存实现。
