---
id: tools-burp-autodecoder-header-antireplay-sign-resign
title: autoDecoder 接口加解密通道接本地 Flask 重算防重放签名头：逆向前端 Timestamp/NonceStr/Signature 三元组后 Repeater/Intruder 自动改包
type: scenario
domain: tools
path: tools/burp
technique: autodecoder-generic-request-rewrite-header-signature-resign
tags:
- burp
- autodecoder
- flask
- signature
- anti-replay
- md5
- js-reverse
- header
- repeater
- intruder
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:22:57+08:00'
  notes: 已对照原文与24张图核对：Timestamp/NonceStr/Signature 生成、GET排序与末尾&拼接、POST JSON紧凑序列化、MD5、Flask替换头与autoDecoder配置均一致；原文无组件版本信息
url: /docs/tools/burp/tools-burp-autodecoder-header-antireplay-sign-resign/
draft: false
kb_aliases:
- header 防重放绕过
- Timestamp NonceStr Signature 三元组
- nonceStr uuid4 签名重算
- autoDecoder 自动加签
- Flask 自动替换请求头
- 前端签名自动重算
- 防重放签名头重签
---

## 一句话结论

当站点把防重放校验放在请求头三元组 `Timestamp`/`NonceStr`/`Signature`（Signature=MD5(参数串+timestamp+nonceStr+key)）时，先用 DevTools 断点还原签名算法，再把 Burp 插件 autoDecoder 的“接口加解密”当作通用请求改写通道：每个即将发出的请求先交给本地 Flask 服务，由它按同一算法重算并追加三个头，Flask 再按插件约定格式返回新请求包，即可让 Repeater/Intruder/Proxy 的每次改包、重放、爆破都自动带上合法签名。

## 原理

- **前端防重放三元组的生成逻辑**：axios 请求拦截器为每个请求计算 `Timestamp = Date.now()`（毫秒）、`NonceStr = uuid4()`（前端 `create()` 内部走 `_create4` 随机分支），并计算 `Signature` 后写入 header。签名原文的拼接为：
  - GET：把 query 参数字符串按 `&` 分割排序——`split('&').sort().join('&')`，等价于对参数名做字典序排序（前端还有个 `v()` 遍历 `Object.keys(t).sort()` 的等价实现）——再拼 `timestamp=<ms>&nonceStr=<uuid>&key=<前端硬编码 key>`；
  - POST(JSON)：按前端 `JSON.stringify` 的字段顺序与紧凑分隔符序列化原始 data，再拼 `&timestamp=...&nonceStr=...&key=...`；
  - 最后 `Signature = MD5(上述字符串)`（小写 hex，与 Python `hashlib.md5().hexdigest()` 一致，已在浏览器控制台与在线工具对照验证）。
- **为什么签名可被绕过**：签名材料（算法、key）随前端 JS 下发，任何持有网页的人都能离线复算；服务端若能通过校验，只说明请求格式正确，不能证明请求来自真实客户端。防重放是否成立取决于 `NonceStr` 是否由服务端签发并一次性消费——本例中是前端自己生成的随机 uuid，服务端无法与历史记录比对，等于没有防重放。
- **为什么能自动改写**：autoDecoder 的“接口加解密”模式会把 Burp 即将发出的原始请求（请求行+headers+body）以表单字段 POST 给用户配置的接口，并要求接口返回固定格式 `headers + "\r\n\r\n\r\n\r\n" + body`。利用这一点，Flask 服务不必做任何加解密，而是解析请求行里的 method/URI、GET query 或 JSON body，重算签名后把 `Timestamp`/`Noncestr`/`Signature` 三个头追加到 headers 里返回；插件再把新请求包发往目标。勾选模块（Proxy/Repeater/Intruder/插件扩展）后，所有改动过的请求都会被自动重签，不再出现 `invalid nonceStr`。
- **GET 排序是最容易翻车的细节**：不改参数顺序时签名偶尔能对上（原文一开始手工测试“时而可以时而不行”），一旦参数被 Burp 重排或增删，排序逻辑不一致就会失败；复刻时必须保证 `sorted(query.split('&'))` 再 join，且拼接时参数串末尾带 `&` 再接 `timestamp=`。
- **配置生效条件**：autoDecoder 的“接口加解密”需选择“对数据头进行处理”、填写加解密域名并点击“保存配置”，否则 Repeater 模块可能不生效；只处理请求方向时解密接口可留空或原样返回。

## 触发条件

- 请求头存在 `Timestamp`/`NonceStr`/`Signature`（或同义三元组），直接重放返回 `invalid nonceStr`、签名错误或参数无效。
- 签名算法可在前端 JS 中定位并还原（全局搜索参数名、断点在 axios 拦截器），签名 key 硬编码或可由前端推导。
- 服务端只校验客户端可复算的签名/时间戳，NonceStr 不是服务端一次性下发并绑定会话的挑战值。
- Burp 已装 autoDecoder 插件，本机可运行 Flask（示例监听 8888），目标流量经过 Burp。
- 仅限授权测试。

## 利用步骤

1. 抓包重放原始请求确认被防重放拦截（如返回 `{"code":500,"msg":"invalid nonceStr"}`），记录三个 header 的位置与大小写。
2. DevTools 全局搜索 `nonceStr`/`signature` 命中前端拦截器；在生成 `t.headers["signature"]` 的行下断点，刷新页面使断点命中，读取局部变量得到完整拼接公式、请求方法分支与 key。
3. 在控制台执行签名函数（如 `d(o)`）确认输出为 MD5 小写 hex，并用在线哈希工具对同一原文验证。
4. 用 Python 复刻：GET 时 `"&".join(sorted(query.split("&")))`（空 query 则省略参数串）；POST JSON 时用与前端 `JSON.stringify` 相同的紧凑序列化（`json.dumps` 后用 `separators=(",", ":")` 处理，注意 ensure_ascii 与前端是否转义非 ASCII 一致）；拼 `&timestamp=<ms>&nonceStr=<uuid4>&key=<key>` 后取 MD5，先用单条请求验证与原包签名可复现。
5. 写 Flask 服务：`/refresh` 接收 `dataHeaders`（可选 `dataBody`），从请求行解析 method 与 URI，重算三个头并追加为 `Timestamp: ...\r\nNoncestr: ...\r\nSignature: ...`，返回 `headers + "\r\n\r\n\r\n\r\n" + body`；`/decode` 可只做原样返回（响应方向无需处理）。
6. 启动 Flask（`app.run(host="0.0.0.0", port=8888)`）；在 autoDecoder“接口加解密”页配置加密接口 `http://127.0.0.1:8888/refresh`，选择“对数据头进行处理”，填写加解密域名，勾选代理/重放器/Intruder/插件扩展，点击“保存配置”。
7. 在 Repeater 中改参数重放，确认服务端返回 200/业务成功；若要验证头确实被改写，可把插件转发目标临时指向自己的监听端口观察实际请求。
8. 之后即可在 Intruder 批量 fuzz/枚举时由插件逐请求自动重签，继续后续漏洞测试。

## PoC

```python
from flask import Flask, request
import hashlib, json, time, uuid, urllib.parse

KEY = "<前端 JS 中提取的 key>"
app = Flask(__name__)

def md5(s):
    return hashlib.md5(s.encode("utf-8")).hexdigest()

def sign_string(method, uri, body):
    ts = str(int(time.time() * 1000))
    nonce = str(uuid.uuid4())
    if method == "GET":
        q = urllib.parse.urlsplit(uri).query
        base = "&".join(sorted(q.split("&"))) + "&" if q else ""
    else:  # POST JSON：与前端 JSON.stringify 相同的紧凑序列化
        base = json.dumps(json.loads(body), separators=(",", ":")) + "&"
    o = base + "timestamp=" + ts + "&nonceStr=" + nonce + "&key=" + KEY
    return ts, nonce, md5(o)

@app.route('/refresh', methods=["POST"])
def refresh():
    headers = request.form.get('dataHeaders')
    body = request.form.get('dataBody') or ""
    if headers is None:
        return body
    method, uri = headers.splitlines()[0].split(" ")[0], headers.splitlines()[0].split(" ")[1]
    ts, nonce, sig = sign_string(method, uri, body)
    headers += f"\r\nTimestamp: {ts}\r\nNoncestr: {nonce}\r\nSignature: {sig}"
    return headers + "\r\n\r\n\r\n\r\n" + body

if __name__ == '__main__':
    app.run(host="0.0.0.0", port=8888)
```

关键验证：同一请求在浏览器中由前端函数算出的 Signature 与 Python MD5 结果一致；配置插件后在 Repeater 重放，请求头中出现新的 `Timestamp`/`Noncestr`/`Signature` 且响应由 `invalid nonceStr` 变为正常业务数据。

## 变体与关联

- **签名放 body/URL 参数**：同一思路只是改 Flask 中的解析与回写位置；URL 参数签名载体见 [[tools-burp-js-debug-sign-reverse-java-extension-resign]]（自研 Java 扩展）、[[tools-burp-burpy-execjs-sign-resign-msgid]]（Burpy+execjs）、[[tools-burp-signme-graalvm-js-rule-hash-sign-replay]]（SignMe GraalVM 规则）。
- **key 动态/算法难还原**：不抠算法，改用 JSRPC 在浏览器运行时调用前端函数，见 [[tools-burp-autodecoder-flask-sekiro-jsrpc-body-encrypt-decrypt]]；autoDecoder 也可搭配 Sekiro 完成 body 级加解密。
- **body 加密而非签名**：autoDecoder 的经典用法见 [[tools-burp-autodecoder-flask-custom-encrypt-decrypt-script]] 与 [[tools-burp-encrypted-api-proxy-decrypt-resign]]（mitmproxy 双代理等价方案）。
- **检测服务端是否真校验签名**：可先用三路对照（正确签名/错误签名/去掉签名）判断是否存在校验，见 [[web-generic-auth-api-signature-validation-differential-test]]；签名可复算的根本原因见 [[web-generic-auth-client-recomputable-signature-forge]]。
- **非目标特征**：若 NonceStr 由服务端下发、一次性消费且绑定会话，或签名 key 在服务端且每次会话动态下发并参与挑战，单纯重算无法绕过，需要回到业务层找缺口。

## 检测与防御

- **服务端防御**：防重放 nonce 必须由服务端签发、与会话绑定、一次性消费并在校验后立即失效；签名覆盖 method、path、body、时间戳与 nonce；时间窗收窄；签名密钥不硬编码在客户端，改用服务端会话密钥。
- **检测**：同一账号短时间大量签名合法但参数异常的请求（扫描器 payload、枚举 ID）；时间戳分布异常（如每次请求时间戳均为新生成且间隔极小）；nonce 格式与真实客户端（uuid4 布局）一致但频次异常；UA/指纹与业务场景不符。
- **边界认知**：客户端加密与前端签名只是提高测试成本，不是安全边界；混淆只增加还原时间，工程上必须把授权与防重放落在服务端。
