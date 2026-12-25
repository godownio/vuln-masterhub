---
id: web-generic-auth-registration-activation-code-six-digit-bruteforce
title: 注册后 6 位数字激活码无速率限制：每次 GET 抓 hidden token 后对 activate.php 遍历 000000-999999 爆破激活账号
type: scenario
domain: web
path: web/generic/auth
technique: registration-six-digit-activation-code-bruteforce
tags:
- php
- auth
- brute-force
- activation-code
- invitation-code
- weak-token
- registration
- csrf-token
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:34:08+08:00'
  notes: 已对照原文与截图核对：登录提示 6 位激活码、activate.php 隐藏 token 抓取后遍历 000000-999999、403 判定命中 000511、userid 16 均与原文脚本一致；未独立复现。
url: /docs/web/generic/auth/web-generic-auth-registration-activation-code-six-digit-bruteforce/
draft: false
kb_aliases:
- 激活码爆破
- 邀请码爆破
- 6 位验证码无速率限制
- activate.php 爆破
- 注册激活码遍历
- activation code brute force
---

## 一句话结论

新注册账号登录时提示“账号未激活，请提交 6 位激活码”，`activate.php` 的激活表单只校验 `userid` + 6 位数字 `activation_code` + 隐藏 `token`，没有失败次数限制、验证码或锁定；脚本保持同一会话、每次先 GET 页面用正则抓出 `name='token'` 的隐藏字段再 POST 猜测，遍历 `000000`–`999999` 即可在十万级请求内爆破出正确激活码（原文脚本命中 `000511`），账号随后正常登录。

## 原理

- **码空间过小 + 无速率限制**：6 位纯数字激活码只有 10^6 种，接口对错误尝试不计数、不延迟、不锁定、无图形/短信验证码，可在线穷举。
- **状态区分**：激活失败返回 403（原文脚本以 `status_code != 403` 判定命中），成功则返回正常页面/重定向，脚本据此提前结束。
- **CSRF token 不构成防护**：表单里有隐藏 `token` 字段，但脚本每次猜测前先 GET `activate.php` 取新 token 再一起提交，token 只防跨站伪造，不防自动化暴力枚举。
- **userid 可控**：POST 里带自己的 `userid`（原文 `userid:16`），激活接口按该 id 与 `activation_code` 匹配后即把账号置为已激活。
- 与真实邮箱/短信验证码不同，这类“激活码/邀请码”常被硬编码为短数字并暴露在注册激活流程中，是典型的逻辑层弱令牌。

## 触发条件

- 注册后账号处于未激活状态，需提交短数字激活码/邀请码才能登录。
- 激活接口无尝试次数限制/无验证码/无限速（或有可绕过的限速）。
- 激活码为纯数字短码（位数 ≤ 6，或有可预测的生成规律）。
- 攻击者能用自己的会话反复调用激活接口，且能通过状态码/响应内容区分成功与否。

## 利用步骤

1. 注册普通账号并登录，看到提示“Your account is not yet activated! Please submit the 6 digit code for activation”。
2. 访问 `activate.php`，确认表单字段：`userid`、`activation_code`（6 位数字）、隐藏 `token`。
3. 写脚本：保持同一 `PHPSESSID`，每次（或换 token 时）先 GET `activate.php`，用正则 `'hidden' name='token' value='(.*?)'>` 取 token，再 POST `userid`、补零后的 6 位 `activation_code`、`token`。
4. 依次遍历 `000000`–`999999`，以 `status_code != 403` 作为命中条件；原文命中 `000511`。
5. 用激活后的账号登录，进入后续功能（原文进而发现用户列表页源码注释中的密码哈希，见关联卡）。

## PoC

原文爆破脚本（核心逻辑）：

```python
import requests
import re
s = requests.session()

def post(num):
    url = 'http://target/activate.php'
    cookie = {'PHPSESSID': '<自己的会话ID>'}
    proxies = {'http': 'http://127.0.0.1:8080'}
    t = s.get(url=url, cookies=cookie)
    token = re.search("'hidden' name='token' value='(.*?)'>", t.text).group(1)
    post_data = {'userid': 16, 'activation_code': num, 'token': token}
    t = s.post(url=url, cookies=cookie, data=post_data)
    print(num)
    return t

for i in range(0, 100000):
    t = post((6 - len(str(i))) * '0' + str(i))
    if t.status_code != 403:
        print('get', num)
        break
```

（原文输出命中 `000511`；`userid` 与端口按目标调整。）

## 变体与关联

- 同类弱令牌爆破：[[web-generic-auth-wordpress-plugin-pravel-activation-code-bruteforce]]（插件 4 位 `rand()` 激活码无速率限制，未认证爆破接管账号）、[[web-generic-auth-otp-bruteforce-password-reset-ato]]（忘记密码 4 位 OTP 爆破重置）、[[web-generic-auth-sms-4digit-code-bruteforce-arbitrary-registration]]、[[web-generic-auth-sms-login-4digit-code-bruteforce-account-takeover]]——产品与入口不同，本质都是“短数字码 + 无尝试上限”。
- 变体：若接口无 CSRF token 可去掉 GET 取 token 一步；若有限速可用多会话/多 IP 并发，或先枚举生成时间/规律缩小范围；Burp Intruder/ffuf 数字枚举同样可用。
- 边界：强随机长码、失败次数锁定、验证码、按账号/IP 限速、码与 userid 绑定且一次性有效，可阻断。

## 检测与防御

- 检测：同一账号/会话对 `activate.php` 等高频率 POST（数百~十万次）；连续 403 响应的突发序列紧跟一次非 403；同一 IP 短时间大量 6 位数字参数。
- 防御：激活码用足够长的随机串（≥ 20 位/128bit，带过期时间、一次性失效）；失败计次并锁定/延迟（指数退避）；加图形或速率限制；激活码与会话/userid 强绑定并服务端签名；记录并告警异常枚举行为。
