---
id: web-generic-jwt-rs256-weak-public-key-factor-private-forge
title: JWT RS256 弱公钥伪造：两枚合法令牌恢复模数 n，RsaCtfTool 分解私钥后直接以 RS256 签任意身份
type: scenario
domain: web
path: web/generic/jwt
technique: weak-rsa-public-key-jwt-forgery
tags:
- web
- jwt
- rs256
- rsa
- weak-key
- rsa_sign2n
- rsaCtftool
- auth-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1133
  verified_at: '2026-12-13T08:13:12+08:00'
  notes: 已对照原文与30张图片核对；双令牌经jwt_forgery恢复n并生成多组公钥、RsaCtfTool还原私钥后以RS256重签admin与原文一致；弱密钥成因原文未明示，卡片按可分解弱点表述；未本机执行
url: /docs/web/generic/jwt/web-generic-jwt-rs256-weak-public-key-factor-private-forge/
draft: false
kb_aliases:
- RS256 弱公钥伪造
- JWT 公钥分解
- rsa_sign2n 恢复公钥
- 弱 RSA 密钥 JWT
- 双令牌恢复模数
- RsaCtfTool JWT
---

## 一句话结论

当服务端用 RS256 签发/校验 JWT、不公开公钥但 RSA 模数过弱（可分解）时，攻击者拿两枚合法 RS256 令牌即可用 s^e mod n 关系恢复模数 n 并重建公钥文件，再用 RSA 分解工具由公钥还原私钥，最后以 RS256 私钥签任意 payload（如 username=admin）通过验签——不需要算法混淆，也不需要服务器接受 HS256。

## 原理

- **从签名反推模数**：RSA 签名满足 s^e ≡ m (mod n)，e 通常固定为 65537。对同一密钥的两个不同签名/消息对，s^e − m 都是 n 的倍数，求两组值的最大公约数即可恢复 n；据此可重建 x509/pkcs1 格式公钥（rsa_sign2n / jwt_forgery 一类工具的数学基础，输出多组 multiplier 候选，需逐个尝试哪个与服务端验签匹配）。
- **弱公钥分解**：恢复公钥只拿到 n 和 e；若 n 生成过弱（短模数、弱素数、多素数、共享因子等），RSA 攻击工具内置费马分解、小 q、共模、Boneh-Durfee 等可直接由公钥分解出私钥。
- **直接 RS256 重签**：拿到私钥后按服务端同样的 RS256 算法签名，服务端用公钥正常验签即可通过；整个信任链的根基“私钥不可由公钥推出”被弱密钥生成打破，alg 白名单等防护对本手法无效。
- **与算法混淆的区别**：算法混淆依赖服务端同时接受 HS256 并把公钥当 HMAC 密钥；本手法全程使用 RS256，适用于只信任 RS256 的目标。

## 触发条件

- 服务端使用 RS256 JWT，且攻击者能获得至少两枚合法签名令牌（任意账号注册/登录即可）。
- RSA 公钥存在可分解弱点（模数长度不足、素数生成有缺陷、共享因子等）。
- 攻击者能在请求中替换 token（cookie/header），且目标鉴权完全依赖 JWT 验签结果。

## 利用步骤

1. 注册两个账号并登录，取得两枚 payload 不同、均为 RS256 签名的 JWT。
2. 用 rsa_sign2n / jwt_forgery 处理这两枚 token：求 GCD 恢复 n，生成若干 `<n>_65537_x509.pem` / `<n>_65537_pkcs1.pem` 公钥候选。
3. 用 RSA 攻击工具对公钥分解私钥：`python RsaCtfTool.py --publickey key.pub --private`；成功则得到 PEM 私钥。
4. 用私钥构造 header `{"alg":"RS256","typ":"JWT"}`、payload 为目标身份（如 `{"username":"admin"}`）的 JWT 并签名。
5. 用伪造 token 替换 cookie 访问受保护路由（如 profile、后台接口），确认身份/权限变为 admin，再继续后续利用。

## PoC

```bash
# 1) 两枚合法 RS256 JWT 反推公钥（输出多个候选 pem）
python3 jwt_forgery.py <jwt1> <jwt2>
# 2) 弱公钥分解私钥
python RsaCtfTool.py --publickey <n>_65537_x509.pem --private
# 3) 以 RS256 私钥签管理员 payload
python3 - <<'PY'
import jwt
key = open('private.pem').read()
print(jwt.encode({'username': 'admin'}, key, algorithm='RS256'))
PY
```

（片段为原理示意，未在本机执行；实际 token 结构、payload 字段与目标一致才可通过鉴权。）

## 变体与关联

- [[web-generic-jwt-rs256-hs256-confusion-key-recovery]]：同样用两枚 RS256 令牌恢复公钥，但后续把公钥当 HMAC 密钥做 HS256 混淆；本卡是在密钥过弱时分解出私钥并以 RS256 签名，适用于只接受 RS256 的目标。
- [[web-generic-jwt-rs256-hs256-confusion]]：算法混淆基础卡。
- [[web-generic-jwt-jwk-header-injection]]、[[web-generic-jwt-jku-header-hijack]]：攻击者控制验签公钥来源的其他 JWT 信任问题。
- [[ctf-forensics-cobaltstrike-weak-rsa-metadata-task-decrypt]]：同一“弱 RSA 公钥可分解”原理在 C2 取证场景的应用。

## 检测与防御

- **密钥强度**：JWT 使用 ≥2048 位 RSA 且以安全方式生成素数，定期轮换，禁止共享素数/多素数等弱配置。
- **不要把“公钥不公开”当防护**：公钥可由签名恢复，密钥强度才是唯一防线；应假设攻击者已知 n、e。
- **验签侧**：校验 alg 白名单仍要做（防混淆），但本手法不触发；可在服务端额外绑定 jti/kid 与签发记录，检测同一账号 token 被重签。
- **监控**：JWT 验签失败突增、身份字段与登录记录不一致、短时间内出现合法签名但未签发的 token。
- **代码审计**：检查密钥生成参数、模数长度、是否存在硬编码/复用密钥。
