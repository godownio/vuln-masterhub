---
id: web-generic-auth-cookie-frontend-aes-key-cookie-forge-role-escalation
title: 前端 JS 泄露 AES key/iv 的加密身份 Cookie 伪造：解密改 role/权限位与用户名重加密，业务只验 token 不验完整性导致越权与 XSS
type: scenario
domain: web
path: web/generic/auth/cookie
technique: frontend-aes-key-identity-cookie-forge-role-escalation
tags:
- web
- cookie
- auth
- privilege-escalation
- aes-cbc
- hardcoded-key
- info-leak
- xss
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V995
  verified_at: '2026-11-21T20:20:11+08:00'
  notes: 已对照原文与9张图核对：settingService.js泄露apikey/apiv=1234567812345678与session_cookie_name、Cookie名称_ISM5V85_LOG_ON_INFO、AES工具解密出token/userAccount/isSuperUser/role映射JSON、全0提示无权限/全1恢复、userAccount注入script后弹窗、复测login.min.js含def_key与CBC/ZeroPadding/CryptoJS、3012登录请求加密体均与原文一致；原文无产品版本信息未设versions；与cbc-bitflip/myblog等卡非同链；无sources/作者/文章ID。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-frontend-aes-key-cookie-forge-role-escalation/
draft: false
kb_aliases:
- js-aes Cookie 越权
- settingService.js apikey/apiv 泄露
- AES-CBC ZeroPadding Cookie 伪造
- 加密 Cookie 完整性缺失
- role 权限位全 0 全 1
- 登录名 XSS
- login.min.js 密钥泄露
---

## 一句话结论

目标系统把 3012 认证接口返回的 token 与权限参数用前端 js-aes 加密成 cookie 交给 12017 业务系统；前端 `settingService.js` 明文写死 AES key/iv `1234567812345678`，攻击者可解密 cookie 得到 `token`/`userAccount`/`isSuperUser`/`role` 权限位等 JSON，把权限位全改 0/1 或把用户名改成带 `<script>` 的内容重新加密回填，而业务端只校验 token 真实性、不校验 cookie 完整性，于是同一枚自造 cookie 即可实现越权（恢复/剥夺页面权限）与登录名 XSS；复测时后端虽修复校验，但 `login.min.js` 中 key/iv 仍可全文搜出。

## 原理

- **双端口架构**：3012 为身份认证接口，JSON 返回 token 与权限参数（登录请求本身也用 `{"methodName":"UserLogin","data":"<base64>","encrypt":"true"}` 形式加密）；12017 为业务系统，前端调用 js-aes 把身份 JSON 加密后作为 cookie（名为 `_ISM...LOG_ON_INFO` 一类）随每个业务请求提交。
- **cookie 里就是明文授权数据**：解密后 JSON 形如 `{"token":"AB59...","userName":"...","userAccount":"...","isSuperUser":true,"loginTime":"...","role":[...],"1000":"1","1001":"1",...,"userType":"1",...}`——包含 token、用户名、超管标志和一张"权限 ID→0/1"的映射表，业务端据此渲染菜单与判定权限。
- **AES 不是完整性保护**：前端用 AES-CBC（ZeroPadding，输出 base64）加密，但 key 与 iv 直接写在 `settingService.js`：`apikey: "1234567812345678"`、`apiv: "1234567812345678"`。任何访问者都能解密、修改、重新加密，cookie 因此等价于客户端可写的授权数据；业务系统与认证接口彼此独立，只验证 token 真实性，没有校验 cookie 是否由服务端签发（无签名/MAC/会话绑定）。
- **越权与 XSS 同源**：权限位全 0 时页面提示"用户没有页面查看权限"，全 1 时菜单与页面恢复——证明授权完全来自 cookie；`userAccount` 被直接渲染，改成 `admin</span><script>alert(0)</script>` 重新加密后即触发弹窗。
- **前端加密不等于安全边界**：复测显示后端已加验证逻辑，但 `Ctrl+Shift+F` 在 `login.min.js` 仍能搜到 `encrypt` 与新的 `def_key`/`def_iv` 常量，只要还有接口信任该 cookie 结构，伪造能力就依然存在；对称密钥下发到前端即公开。

## 触发条件

- 业务系统信任客户端 cookie 中的身份/授权字段，且只校验 token（或根本不校验 cookie 完整性），无 HMAC/签名、无服务端会话绑定。
- AES key/iv 可在前端 JS 中获取（明文常量、可预测弱值，如本文的 `1234567812345678`）。
- 攻击者能访问业务端口并携带自定义 Cookie；需要一个可解密样本（自己的登录 cookie）即可摸清 JSON 结构。
- 用户名等 cookie 字段未编码地回显到页面（XSS 条件）。

## 利用步骤

1. 打开业务系统前端 JS，在 `settingService.js` 中找到 `apikey`/`apiv`（本例均为 `1234567812345678`）与 `session_cookie_name`，确认 AES 模式（CBC/ZeroPadding/base64）。
2. 登录后从 12017 业务请求中取出 Cookie 值，用 key/iv 做 AES-CBC ZeroPadding 解密，得到含 `token`、`userAccount`、`isSuperUser`、`role` 权限映射表的 JSON。
3. 修改权限位做验证：把权限映射全部置 `"0"` 重新加密回填 → 页面提示"用户没有页面查看权限"；全部置 `"1"` → 菜单/页面恢复，证明 cookie 即授权来源。
4. 构造 XSS：把 `userAccount` 改为 `admin</span><script>alert(0)</script>`（或等价的标签闭合载荷），重新加密并覆盖 Cookie，刷新页面触发弹窗。
5. 复测/绕过：即使后端补充了 cookie 校验，仍在前端 `login.min.js` 全文搜索 `encrypt`、`def_key`、`def_iv` 找新的密钥常量；若某业务接口仍只信任 cookie 或以相同结构校验，按同样方式重签。

## PoC

解密/重加密的核心（Python，等价于前端 CryptoJS AES-CBC + ZeroPadding + base64）：

```python
from Crypto.Cipher import AES
import base64, json

KEY = IV = b"1234567812345678"

def dec(cookie_b64):
    pt = AES.new(KEY, AES.MODE_CBC, IV).decrypt(base64.b64decode(cookie_b64))
    return json.loads(pt.rstrip(b"\x00"))

def enc(obj):
    pt = json.dumps(obj, separators=(",", ":")).encode()
    if len(pt) % 16:                      # ZeroPadding 只在非整块时补 0
        pt += b"\x00" * (16 - len(pt) % 16)
    return base64.b64encode(AES.new(KEY, AES.MODE_CBC, IV).encrypt(pt)).decode()

d = dec(open("cookie.txt").read().strip())
d["userAccount"] = "admin</span><script>alert(0)</script>"
for k in list(d):
    if k.isdigit():                       # role 权限位映射
        d[k] = "1"
print(enc(d))                             # 重新加密后的 Cookie
```

## 变体与关联

- 与 [[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]] 对比：位翻转不需要密钥、只能改首块明文；本条拿到前端泄露的 key/iv，可从零构造任意字段（权限位、超管标志、用户名），能力更强。
- 与 [[web-generic-auth-myblog-hardcoded-aes-cookie-forgery]]（服务端源码硬编码 AES 盐值）、[[web-generic-auth-hardcoded-des-session-forgery]]（ERP 硬编码 DES 会话）同属"加密 cookie 无完整性 + 密钥可获取"，本条的特殊点是密钥直接暴露在前端 JS、且业务/认证双系统只验 token 不验 cookie。
- 变体：把 AES 换成前端 RSA 公钥加密也解决不了越权——前端公钥加密后服务端解密，攻击者仍可提交任意明文（公钥本来就公开），必须由服务端签名或维护服务端会话；Base64/序列化 cookie 的同类信任错误见 [[web-generic-auth-cookie-base64-identity-forgery]]。
- 关联面：同一 cookie 里的用户名被渲染 → XSS，可与 [[web-generic-xss-...]] 类卡组合成"越权+XSS"双危害。

## 检测与防御

- **服务端授权**：不要信任 cookie 中的 `role`/权限位/`isSuperUser`；身份只认服务端会话或服务端签名令牌，权限每次从服务端查。
- **完整性**：若必须用客户端 cookie，至少加 HMAC/AEAD（服务端密钥）并在每次请求校验；禁止前端持有可用于伪造的对称密钥。
- **加密方案**：对称加密下发前端 = 密钥公开；RSA 公钥加密只保护传输内容，不防伪造，仍要服务端绑定会话。
- **XSS**：对用户名/账号等字段输出编码与 CSP；统一错误处理，避免"无权限/有权限"差异成为越权 oracle。
- **检测/复测**：前端 JS 全文搜 `aes`、`encrypt`、`apikey`、`apiv`、`def_key`、`def_iv`；业务请求 Cookie 若为 base64 且可解出 JSON（尤其含 role/权限位/token）即为高风险；抓包比对同一用户不同 cookie 的权限差异、以及接口是否接受任意重签 cookie。
