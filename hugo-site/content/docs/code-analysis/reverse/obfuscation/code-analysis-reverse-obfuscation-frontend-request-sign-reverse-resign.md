---
id: code-analysis-reverse-obfuscation-frontend-request-sign-reverse-resign
title: 前端/小程序请求签名逆向与脚本重签：复刻 MD5/HMAC 拼接签名后任意改包测试越权与短信轰炸
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: frontend-request-sign-reverse-resign
tags:
- web
- signature
- bypass
- javascript
- reverse
- miniprogram
- md5
- hmac
- burp
- pentest
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1055
  verified_at: '2026-12-10T23:04:06+08:00'
  notes: 已对照原文全文与全部23张图核对：四案例签名公式（X-SCF-SIGN md5拼接、X-Ves-Signature HMAC-SHA256+base64、inner_api固定串md5、小程序base64(ts)+token+miniSalt+排序data md5）与断点截图一致；appKey/miniSalt值一致；案例1/4重签后成功、案例2/3签名通过后业务侧拒绝，与图一致；dedup最近邻均为不同案例的同族签名卡，非同一利用链；无来源作者URL泄漏，原文未标受影响版本
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-frontend-request-sign-reverse-resign/
draft: false
kb_aliases:
- 签名绕过
- 签名对抗
- 请求签名重算
- sign 重签
- X-SCF-SIGN
- X-Ves-Signature
- 小程序签名逆向
- autoDecoder 重签
---

## 一句话结论

当目标对请求做签名校验（改任意业务参数重放即报“签名错误/签名过期”）时，在前端 JS 或小程序代码中定位签名函数，逆向出参与拼接的字段与算法（MD5/HMAC、是否 base64、是否先做 URL 编码/SHA256/键排序），用脚本按同一逻辑重算 timestamp 与 sign 后替换回请求，即可任意篡改业务参数继续测试越权、短信轰炸等漏洞；签名保护因算法完全暴露在客户端而退化为一致性检查。

## 原理

- **签名必须在客户端生成**：为保证前端能发请求，签名算法、拼接顺序、硬编码盐值/密钥、token 取值都在客户端代码里，对能读 JS/反编译小程序的人完全透明。
- **典型构造**：`sign = MD5 或 HMAC(接口路径 + nonce + 时间戳 + 请求体/参数 + token/salt)`。改包失败的真正原因通常只是“时间戳过期”或“sign 与新 body 不匹配”，把新时间戳代入同一公式重算 sign 即可。
- **定位方法**：在 Sources 中全局搜索签名头字段名（如 `X-SCF-SIGN`、`X-Ves-Signature`）或 `sign`，找到请求拦截器里 `headers["..."]=xxx(t)` 的赋值行下断点，单步跟进被调用的签名函数，从作用域变量逐个确认每一段的来源。
- **四类真实构造**（同一手法的不同变体）：
  1. Header 型 MD5：`md5(接口路径 + "X-SCF-NONCE="+nonce+"&X-SCF-TV="+毫秒时间戳 + body + token)`，nonce 与 token 分别取自 `X-Scf-Nonce`、`X-Auth-Token` 头；
  2. Header 型 HMAC：`base64(HMAC-SHA256(appid + method + base64(SHA256(encodeURIComponent(参数串))) + nonce + 秒级时间戳, appKey))`，appKey/salt 硬编码在 JS；
  3. GET 查询串型：`sign = md5("inner_api." + 秒级时间戳 + ".secret.inner.api.secret.abcdefg21x21")`，sign 与 timestamp 都在 URL 查询参数中，服务端还校验时间窗（过期返回“签名已过期”）；
  4. 小程序型：`sign = md5(base64(秒级时间戳) + token + miniSalt + 处理后的data)`，其中 data 的处理为：JSON 键名排序后逐个拼接 `key+value`，对象/数组类型值置空串，最后删除 `[`、`]`、`"` 字符；token 来自 `wx.getStorageSync(userKey).token`，miniSalt 是包内常量。
- **为什么成立**：服务端只验证“请求内容与签名一致”，而签名所需的全部要素都来自客户端（或可在客户端断点读出）。攻击者具备同样的重算能力后，签名就不再约束参数，剩下的只是服务端是否另做对象级授权与频控。

## 触发条件

- 目标 Web 前端或小程序对请求参数/请求头做签名校验，篡改重放返回“签名错误”“签名已过期”等提示。
- 前端代码可获取：JS bundle 可下载；小程序包可反编译；签名函数未被强混淆，或可通过断点/调试器还原运行时变量。
- 攻击者持有有效会话 token（签名里的 token/salt 可来自自身会话或前端常量）。
- 服务端签名校验通过后缺少对象级授权/频控，改包才能转化为越权、短信轰炸等实际危害——签名绕过只是前置条件。

## 利用步骤

1. **基线确认**：抓一个正常请求，改任意业务参数重放，确认返回签名错误，证明校验真实生效。
2. **定位签名逻辑**：
   - Web：DevTools → Sources 全局搜索签名头名或 `sign` 关键字，定位请求拦截器中的签名赋值行并下断点；
   - 小程序：反编译小程序包（如 wxapkg）后搜索 `sign`/`salt`/`token` 关键字，或 attach 调试器在签名函数处下断点，读取作用域中的 `salt`、token 与中间拼接串。
3. **还原拼接公式**：跟进签名函数，逐段确认拼接内容（接口路径、nonce、时间戳精度、body、header token、硬编码 salt），注意是否有 `encodeURIComponent`、SHA256、base64、HmacSHA256、键排序、对象值置空、特殊字符剔除等预处理。
4. **编写重签脚本**：从原始请求中正则提取 token/nonce/timestamp/body，把 timestamp 替换为当前时间，按同一公式计算新 sign，替换请求头或查询参数中的签名。实现载体可以是 Burp 插件（如 autoDecoder 的 `/encode` 路由回调）或独立 Python 脚本 + 代理。
5. **重放验证**：案例 1、4 重签后直接返回业务成功数据；案例 2、3 重签后返回业务侧错误（`permission deny`、`ticket expired`），说明签名已不再是阻碍，可继续测越权/短信轰炸。
6. 对签名覆盖范围内的参数做越权、枚举与频控测试，并保持请求频率可控。

## PoC

案例 1（Header 型 MD5）的结构化重签脚本：

```python
import hashlib, re, datetime

def resign_header_md5(raw_headers: str, body: str) -> str:
    uri   = re.findall(r"POST\s+(\S+)\s+HTTP", raw_headers)[0]
    nonce = re.findall(r"X-Scf-Nonce:\s*(\S+)", raw_headers)[0]
    token = re.findall(r"X-Auth-Token:\s*(\S+)", raw_headers)[0]
    ts    = str(int(datetime.datetime.now().timestamp() * 1000))
    msg   = uri + "X-SCF-NONCE=" + nonce + "&X-SCF-TV=" + ts + body + token
    sign  = hashlib.md5(msg.encode()).hexdigest()
    raw_headers = re.sub(r"X-Scf-Tv:\s*\S+", "X-Scf-Tv: " + ts, raw_headers)
    raw_headers = re.sub(r"X-Scf-Sign:\s*\S+", "X-Scf-Sign: " + sign, raw_headers)
    return raw_headers
```

案例 2（Header 型 HMAC + base64）的核心计算：

```python
import base64, hashlib, hmac
from urllib.parse import quote

def resign_header_hmac(appid: str, method: str, params: str,
                       nonce: str, ts: str, appkey: bytes) -> str:
    y = base64.b64encode(hashlib.sha256(quote(params, safe='').encode()).digest()).decode()
    cn = appid + method + y + nonce + ts
    return base64.b64encode(hmac.new(appkey, cn.encode(), hashlib.sha256).digest()).decode()
```

案例 4（小程序）data 预处理等价实现：

```python
import base64, hashlib, json

def process_data(e_str: str) -> str:
    e = json.loads(e_str)
    s = ""
    for key in sorted(e.keys()):
        v = e[key]
        if isinstance(v, (dict, list)):
            v = ""
        if v is not None:
            s += f"{key}{v}"
    return s.replace("[", "").replace("]", "").replace('"', "")

def resign_miniprogram(body: str, token: str, ts: str) -> str:
    salt = "<包内 miniSalt 常量>"
    o = base64.b64encode(ts.encode()).decode() + token + salt + process_data(body)
    return hashlib.md5(o.encode()).hexdigest()
```

## 变体与关联

- 变体 1（通用框架）：签名头 + 接口路径 + nonce/时间戳串 + body + token 直接 MD5 拼接；原文借此找到通杀越权。
- 变体 2：HMAC-SHA256 后 base64，参数串先 encodeURIComponent → SHA256 → base64 再参与拼接，appKey 硬编码；改包后返回 `permission deny`（接口本身的鉴权仍在，签名已绕过）。
- 变体 3：GET 查询串签名，sign 只覆盖“固定前缀 + 时间戳 + 固定密钥串”，服务端带时间窗校验（过期提示“签名已过期”），重签后提示水印 ticket 过期，说明签名校验已通过；该接口此前存在短信轰炸。
- 变体 4：小程序签名，需反编译 + 调试器断点确认 salt/token 与 data 处理细节（键排序、对象值置空、删除 `[ ] "`）；处理后的 data 形如 `pageNum1pageSize15`、`customerId950066256926408013`。
- 关联卡片：[[web-generic-auth-api-signature-validation-differential-test]]（先判断签名是否真的校验，未校验则无需逆向）、[[web-generic-auth-api-signature-method-scope-replay-bypass]]（无时效/方法维度绕过，无需重算签名）、[[code-analysis-reverse-obfuscation-aes-cbc-sha256-concat-sign-request-forge]]（签名 + 整体加密的请求伪造）、[[code-analysis-reverse-obfuscation-baidu-translate-v2transapi-sign-restore]]（sign 算法还原）、[[code-analysis-reverse-obfuscation-js-sign-execjs-dependency-patch]]（抽 JS 签名函数直接执行复现）。
- 边界：若签名为服务端下发一次性 nonce/密钥、或在 WASM/原生层完成且难以断点，本手法成本显著上升；若服务端在签名之外做了对象级授权，签名绕过不能直接转化为越权。

## 检测与防御

- **密钥不下前端**：签名改为服务端下发的一次性密钥/nonce，签名密钥不落客户端；避免盐值硬编码在 JS/小程序包中。
- **签名覆盖完整**：绑定 HTTP 方法、路径、全部参数、body 哈希与短时效时间戳，服务端完整校验并在时间窗外拒绝。
- **不把签名当授权**：签名只证明请求未被篡改，不能替代对象级权限校验与短信接口的服务端频控/图形验证。
- **检测**：同一 token 下 timestamp 快速递增、sign 随参数频繁变化但请求特征与前端行为不符、签名失败率与业务成功率异常、来源 IP 请求节奏机械化；对敏感接口（短信、改绑、导出）叠加风控与告警。
