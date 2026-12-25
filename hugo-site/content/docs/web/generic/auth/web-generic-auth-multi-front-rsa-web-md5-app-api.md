---
id: web-generic-auth-multi-front-rsa-web-md5-app-api
title: 同系统多端登录防护不一致：Web 端 RSA 动态密文+验证码，App API 仅 MD5(口令)+无验证码，抓包哈希解密接管管理员
type: scenario
domain: web
path: web/generic/auth
technique: multi-front-auth-posture-gap
tags:
- web
- auth
- app-api
- md5
- rsa
- captcha
- username-enumeration
- credential-reuse
- android
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V965
  verified_at: '2026-11-20T07:15:39+08:00'
  notes: 已对照原文与图03/04/05/13/15/16/17/18核对：Web端RSA exponent=010001+modulus动态密文、失败后验证码不可复用、App /api/MobileServiceAPI/Login传32位MD5、okhttp/3.4.1、在线反查得Bzh@1234登录App管理员、人名+123批量200均一致。未验证点：hash直接重放未实测（卡内已注明），时间线为推断。
url: /docs/web/generic/auth/web-generic-auth-multi-front-rsa-web-md5-app-api/
draft: false
kb_aliases:
- App接口密码MD5
- 抓包解密管理员密码
- Web端RSA加密转App
- 登录双端安全落差
- App登录无验证码
- 多端认证短板
---

## 一句话结论

同一套业务系统往往同时有 Web 登录和配套 App 的 `/api/...` 登录接口，二者共用账号但防护不对等：Web 端用 RSA 公钥加密口令（每次密文随机）并在失败后弹验证码，App 接口却直接传无盐 MD5(口令)、无验证码；攻击者放弃 Web 正面，从 App 抓包拿到管理员口令哈希，在线反查/离线爆破出明文后登录 App 管理端，再以弱口令/默认口令批量获取普通账号，最终回到 Web 端完成利用。

## 原理

- **口令前端加密只保护传输，不保护账号**：Web 前端用 JSEncrypt 一类库以硬编码公钥加密口令（`exponent=010001` + `modulus`），PKCS#1 v1.5 填充带随机数，所以同一口令两次密文不同，抓包重放与固定密文爆破都不可行；但只要攻击者能拿到明文或等价的哈希，加密就不构成额外防护。
- **多端实现不一致**：App 接口由另一套代码/网关实现，常见做法是客户端先算 `md5(password)` 再提交，服务端直接比对哈希；这类接口通常没有验证码、没有失败锁定，且兼容旧版本客户端，难以单独加固。
- **MD5 口令哈希约等于口令**：无盐 MD5 可先用在线反查站/彩虹表命中弱口令，命中不了再上 hashcat；对 App 而言，提交 `md5(明文)` 就能完成认证——如果接口不区分“明文口令”和“哈希”，抓到的哈希本身就是可用凭据（重放/横向），原文未验证直接重放，但属于同类接口的常见风险。
- **账号面共享**：App 管理员账号与 Web 后台是同一批人/同一套用户名；App 管理端里的业务数据（上报人、账号列表）还能反过来提供 Web 端用户名与账号格式。
- **木桶效应**：安全强度由最弱入口决定；Web 端把爆破门槛抬高（动态密文+验证码+不可复用验证码），反而把攻击者推向防护更弱的移动端接口。

## 触发条件

- 目标存在 Web 登录与配套 App（或 H5/小程序）登录接口，共用账号体系。
- 能获取 App 安装包并代理抓包（可配合“help 手册二维码下载”与“域名失效 hosts 重绑”手法）。
- App 登录接口使用无盐 MD5/SHA1 等弱哈希或可直接重放的凭据，且无验证码/限速。
- Web 端错误信息可枚举用户名（如“用户不存在”），或能从 App 业务数据获得用户名。

## 利用步骤

1. Web 端确认防护：观察登录 JS 是否有 RSA/AES 加密（搜索 `encryptedString`、`modulus`、`publicKey`），验证同一口令两次密文是否不同；故意失败一次观察验证码是否出现、能否复用、能否被常见 OCR 识别。
2. 用户名枚举：利用“用户不存在/密码错误”差异确认有效账号（如 `sysadmin`、`admin`），并手工/字典猜解口令；若前端加密+验证码导致爆破不可行，先记录账号。
3. 找到同系统 App：从帮助手册二维码、官网下载页、应用市场或流量中的包名获取安装包，模拟器安装并代理抓包。
4. 在 App 登录请求中定位认证接口（如 `GET /api/MobileServiceAPI/Login?loginAccount=...&password=<hash>`），确认 password 为 32 位十六进制 MD5、无验证码、无时间戳/nonce 校验。
5. 取一个高权限账号的哈希（管理员登录、或从接口返回/本地存储获得），先在线 MD5 反查，再用 hashcat `-m 0` + 常见字典/规则爆破。
6. 用解出的明文登录 App 管理端，确认权限；在管理端收集用户名/姓名格式、业务数据与上传等功能，形成对 Web 端的账号字典。
7. 用“姓名/拼音用户名 + 默认口令（如 123）”批量尝试 Web 与 App 登录，命中普通账号后回到 Web 端做上传/越权等后续利用。

## PoC

```text
# Web 登录前端 RSA 加密（JSEncrypt 风格，密文每次不同）
var exponent = "010001";
var modulus  = "<硬编码 RSA 公钥模数>";
var key = new RSAKeyPair(exponent, "", modulus);
$("#userPw").val(encryptedString(key, inputPwd));
```

```http
GET /api/MobileServiceAPI/Login?loginAccount=admin&password=<32位MD5> HTTP/1.1
Host: target.example.com:20000
User-Agent: okhttp/3.4.1
Accept-Encoding: gzip, deflate
Connection: close
```

```text
# 口令哈希离线处理
hashcat -m 0 <md5> /usr/share/wordlists/rockyou.txt -r best64.rule
# 或先在线反查（示例哈希为 "password"）
5f4dcc3b5aa765d61d8327deb882cf99
```

## 变体与关联

- 变体：App 接口把口令哈希放进 JSON/AES 请求体，需先从 APK 逆出签名/加密逻辑，相关逆向见关联卡。
- 变体：若接口接受哈希直接登录（不要求明文），抓到的哈希可用于 pass-the-hash 式重放；该点原文未验证，需实测确认是否存在 nonce/时间戳。
- 变体：Web 端口令加密为固定密钥 AES/国密时可直接离线复刻加密做爆破，不必转向 App。
- 关联：[[pentest-recon-manual-document-app-installer-qr]]（从手册获取 App）、[[mobile-android-app-stale-api-domain-hosts-rebind-capture]]（App 域名失效抓包）、[[web-generic-auth-captcha-ocr-username-enumeration-same-password]]（验证码枚举+用户名即口令）、[[pentest-initial-access-teacher-name-initials-username-dict-bruteforce]]（姓名生成用户名字典）。
- 边界：App 接口同样启用验证码/限速、口令哈希带随机盐与设备指纹、或 Web/App 账号体系完全隔离时，该路径不成立。

## 检测与防御

- 检测：同一账号短时间内从 App 与 Web 两个来源交替认证；登录请求 `User-Agent: okhttp/*` 且口令字段为 32 位十六进制；MD5 哈希在请求中出现（说明客户端在算哈希）。
- 修复：所有前端统一使用服务端下发的随机 salt/challenge 做口令派生（如 bcrypt/argon2 服务端校验），禁止客户端直接提交可重放的哈希；App 同步启用验证码/设备绑定/失败限速。
- 加固：登录错误信息统一（不区分用户不存在/密码错误）；对 App 接口做签名与时间戳校验；监控弱口令批量登录与跨端异常登录。
