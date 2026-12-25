---
id: web-generic-auth-cookie-php-json-mac-int-zero-loose-compare-admin
title: Base64(JSON) 会话 Cookie 的 MAC 绕过：PHP 松散比较下把 MAC 设为整数 0（0 == '<md5 hex>' 恒真），改 Admin=True 提权
type: scenario
domain: web
path: web/generic/auth/cookie
technique: php-json-cookie-mac-int-zero-loose-compare-admin-forge
tags:
- web
- auth
- cookie
- php
- type-juggling
- weak-comparison
- mac-bypass
- session-forgery
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1429
  verified_at: '2026-12-20T15:07:15+08:00'
  notes: 已对照原文与图24-30核对：GET / 403→POST /index.php、ses Cookie base64 JSON User/Admin/MAC、改 Admin=True 被拒(what are you trying to do huh?)、MAC 改数值 0 后成功返回 flag 均一致；base64 复算通过；PHP 5 == 行为为卡内通用说明
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-php-json-mac-int-zero-loose-compare-admin/
draft: false
kb_aliases:
- PHP 类型混淆绕过 MAC
- MAC 设为 0 绕过校验
- JSON cookie MAC 弱比较
- 松散比较 MAC 绕过
- PHP 类型混淆 cookie 提权
---

## 一句话结论

会话 Cookie `ses` 是 base64(JSON)，字段 `User`/`Admin`/`MAC`（如 `{"User":"whocares","Admin":"False","MAC":"ff6d0a…"}`）；把 `Admin` 改 `"True"` 会因 MAC 校验失败被拒，但服务端用 PHP 松散比较（`==`）比对 MAC：把 JSON 里 `MAC` 改为数值 `0`（不加引号），PHP 5 将非数字开头的 hash 字符串转成 int 0，`0 == "ff6d0a…"` 为真 → 校验通过，`Admin="True"` 生效拿到 flag。

## 原理

- 客户端信任 JSON cookie；`json_decode` 保留类型：字符串 `"0"` 是 string，而裸 `0` 是 int，`true` 是 bool。
- **PHP 5 的 `==` 规则**：int 与 string 比较时 string 先转 int。`"ff6d0a568d61e5a03bcdb04509d5885d"` 不以数字开头 → 转 int 得 0，于是 `0 == "<任意非数字开头 md5>"` 恒 true。因此可把 MAC 字段写成 `0`（或 `true`，非空字符串 == true 也成立）绕过 MAC 校验，同时改 `Admin` 为 `"True"`。
- 相邻魔术：字符串以数字开头时，与对应整数弱相等（如 `"7a5c2…" == 7`、`"68f66…" == 68`，PHP 5 取数字前缀）；0e 开头的 md5 彼此 `==` 相等（魔术哈希）。
- 若服务端用 `===` 严格比较、`hash_equals`、或 PHP 8（数字与非数字字符串比较改为按字符串比较）则 `0 == "ff6d…"` 不成立（PHP 8 下 `"ff6d…" == 0` 为 false）。
- 入口细节：`GET /` 返回 403 Forbidden（Apache），改 `POST /index.php` 才返回改用户名页面（表单 + HTML 注释提示）；Cookie `ses` 在该页下发/携带，base64 解码可见 JSON。
- 修改 Admin=True 而保留原 MAC 时，服务端返回 "what are you trying to do huh?"，证明存在 MAC 校验；绕过即成功。

## 触发条件

- 会话状态存在客户端 Cookie（本例 base64 JSON），含权限字段与完整性字段（MAC/hash）；
- 服务端用 PHP `==` 松散比较校验 MAC（PHP < 8，典型 PHP 5）；
- Cookie 明文结构可被 base64 解码读出（含字段名）。

## 利用步骤

1. 访问站点拿到 `ses` Cookie；base64 解码（Burp Decoder Smart decode）得 `{"User":"whocares","Admin":"False","MAC":"<md5 hex>"}`。
2. 试改 `Admin` 为 `"True"` 并保持原 MAC → 返回错误（确认 MAC 校验）。
3. 构造新 JSON：`{"User":"whocares","Admin":"True","MAC":0}`（MAC 为数值 0，不是字符串），base64 编码（注意 URL 编码 `=` → `%3D`）。
4. 替换 Cookie 重新请求（POST /index.php）→ 返回 flag。
5. 若首页 403：把 GET 改为 POST 同一路径/换到 index.php。

## PoC

```python
import base64, json, urllib.parse

ses = base64.b64decode(urllib.parse.unquote(
    "eyJVc2VyIjoid2hvY2FyZXMiLCJBZG1pbiI6IkZhbHNlIiwiTUFDIjoiZmY2ZDBhNTY4ZDYxZTVhMDNiY2RiMDQ1MDlkNTg4NWQifQ%3D%3D"))
print(ses)                      # {"User":"whocares","Admin":"False","MAC":"ff6d0a..."}

d = json.loads(ses)
d["Admin"] = "True"
d["MAC"] = 0                    # PHP 5: 0 == "ff6d0a..." -> true
new = base64.b64encode(json.dumps(d, separators=(",", ":")).encode()).decode()
print(urllib.parse.quote(new))  # 例如 eyJVc2VyIjoid2hvY2FyZXMiLCJBZG1pbiI6IlRydWUiLCJNQUMiOjB9
```

```bash
# 伪造后的请求（Cookie 值 URL 编码）
curl -s -X POST http://target/index.php \
  -H 'Cookie: ses=eyJVc2VyIjoid2hvY2FyZXMiLCJBZG1pbiI6IlRydWUiLCJNQUMiOjB9'
```

## 变体与关联

- 关联：[[web-generic-auth-php-loose-comparison-token-0e-bypass]]（0e 魔术哈希）、[[web-generic-oauth-email-verify-domain-param-ssrf-self-signed-response-sign-bool-bypass]]（sign 设为 bool true 绕过 `==` 验签）、[[web-php-deserialization-weak-compare-bool-true]]（unserialize 后 == 布尔 true 绕过）、[[web-generic-auth-cookie-cbc-bitflip-iv-first-block-role-forgery]]（加密 cookie 位翻转提权）。
- 变体：`MAC` 传 `true`（bool）与任意非空字符串 `==` 恒等；也可传数组/对象制造==比较错误路径；若服务端把两字段一起比较，可考虑让两边都为真值。
- 边界：PHP 8 起数值与非数字字符串比较按字符串比，`0 == "ff6d…"` 为 false；严格比较 `===` 或 hash_equals 均不受影响。

## 检测与防御

- 防御：完整性校验用 `hash_equals`/`===`；Cookie 用服务端签名（HMAC）或放服务端会话；升级 PHP 8+；不要把 `Admin` 等权限字段放客户端 cookie。
- 检测：审计代码中 `==` 比较 hash/签名字段；WAF 监控 Cookie/base64 JSON 中类型异常（MAC 为数字/布尔）；记录 403 后改 POST 绕过的请求。
